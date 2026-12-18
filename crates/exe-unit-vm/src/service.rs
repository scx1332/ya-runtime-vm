//! The VM runtime started as a service (`start`).
//!
//! [`VmService`] is what the ExeUnit holds: it takes the requests a runtime
//! binary would read from its stdin. [`serve`] runs on the host thread: it
//! starts the runtime with the first request and answers the requests in
//! order, one at a time, as the SDK's server does. Events go to the
//! ExeUnit's handler directly. Stopping the service stops the VM if no
//! shutdown request did; a runtime binary's VM ends with its process.

use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::channel::oneshot;
use futures::future::{BoxFuture, Shared};
use futures::{FutureExt, TryFutureExt};
use tokio::sync::mpsc;

use ya_runtime_api::server as exe;
use ya_runtime_api::server::{AsyncResponse, RuntimeControl, RuntimeHandler, RuntimeService};
use ya_runtime_sdk::runtime_api::server as sdk;
use ya_runtime_sdk::{Context, EventEmitter, Runtime as _, RuntimeDef, RuntimeMode};
use ya_runtime_vm::Runtime;

use crate::convert;

/// Exit code of a service whose runtime failed to start.
const START_FAILED: i32 = 1;
/// Exit code of a service whose runtime panicked, as of a binary that did.
const PANICKED: i32 = 101;
/// How long stopping the VM may take when the service is stopped without
/// the runtime having been shut down first.
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

pub enum Call {
    Hello,
    Run(exe::RunProcess),
    Kill(exe::KillProcess),
    Network(exe::CreateNetwork),
    Shutdown,
}

pub enum Reply {
    Hello(String),
    Run(exe::RunProcessResp),
    Kill,
    Network(exe::CreateNetworkResp),
    Shutdown,
}

type Request = (Call, oneshot::Sender<Result<Reply, exe::ErrorResponse>>);

#[derive(Clone)]
pub struct VmService {
    inner: Arc<Inner>,
}

struct Inner {
    requests: mpsc::UnboundedSender<Request>,
    stop: Mutex<Option<oneshot::Sender<()>>>,
    status: Shared<oneshot::Receiver<i32>>,
}

/// The host thread's end of a [`VmService`].
pub struct Serving {
    requests: mpsc::UnboundedReceiver<Request>,
    stop: oneshot::Receiver<()>,
    status: oneshot::Sender<i32>,
}

impl VmService {
    pub fn new() -> (Self, Serving) {
        let (requests_tx, requests) = mpsc::unbounded_channel();
        let (stop_tx, stop) = oneshot::channel();
        let (status, status_rx) = oneshot::channel();
        let service = Self {
            inner: Arc::new(Inner {
                requests: requests_tx,
                stop: Mutex::new(Some(stop_tx)),
                status: status_rx.shared(),
            }),
        };
        let serving = Serving {
            requests,
            stop,
            status,
        };
        (service, serving)
    }

    fn call(&self, call: Call) -> AsyncResponse<'static, Reply> {
        let (tx, rx) = oneshot::channel();
        let sent = self.inner.requests.send((call, tx));
        async move {
            sent.map_err(|_| exe::ErrorResponse::msg("the VM runtime has stopped"))?;
            rx.await
                .map_err(|_| exe::ErrorResponse::msg("the VM runtime stopped before answering"))?
        }
        .boxed_local()
    }
}

fn unexpected<T>() -> Result<T, exe::ErrorResponse> {
    Err(exe::ErrorResponse::msg(
        "unexpected reply from the VM runtime",
    ))
}

impl RuntimeService for VmService {
    fn hello(&self, _version: &str) -> AsyncResponse<'_, String> {
        self.call(Call::Hello)
            .map(|reply| match reply? {
                Reply::Hello(version) => Ok(version),
                _ => unexpected(),
            })
            .boxed_local()
    }

    fn run_process(&self, run: exe::RunProcess) -> AsyncResponse<'_, exe::RunProcessResp> {
        self.call(Call::Run(run))
            .map(|reply| match reply? {
                Reply::Run(response) => Ok(response),
                _ => unexpected(),
            })
            .boxed_local()
    }

    fn kill_process(&self, kill: exe::KillProcess) -> AsyncResponse<'_, ()> {
        self.call(Call::Kill(kill))
            .map(|reply| match reply? {
                Reply::Kill => Ok(()),
                _ => unexpected(),
            })
            .boxed_local()
    }

    fn create_network(
        &self,
        network: exe::CreateNetwork,
    ) -> AsyncResponse<'_, exe::CreateNetworkResp> {
        self.call(Call::Network(network))
            .map(|reply| match reply? {
                Reply::Network(response) => Ok(response),
                _ => unexpected(),
            })
            .boxed_local()
    }

    fn shutdown(&self) -> AsyncResponse<'_, ()> {
        self.call(Call::Shutdown)
            .map(|reply| match reply? {
                Reply::Shutdown => Ok(()),
                _ => unexpected(),
            })
            .boxed_local()
    }
}

impl RuntimeControl for VmService {
    /// The runtime runs in this process.
    fn id(&self) -> u32 {
        std::process::id()
    }

    fn stop(&self) {
        if let Some(stop) = self.inner.stop.lock().unwrap().take() {
            let _ = stop.send(());
        }
    }

    fn stopped(&self) -> BoxFuture<'_, i32> {
        self.inner
            .status
            .clone()
            // As the runtime API's client does for a lost status.
            .map(|code| code.unwrap_or(1))
            .boxed()
    }
}

/// Passes the runtime's events to the ExeUnit's handler.
struct Events(Box<dyn RuntimeHandler + Send + Sync>);

impl sdk::RuntimeHandler for Events {
    fn on_process_status<'a>(&self, status: sdk::ProcessStatus) -> BoxFuture<'a, ()> {
        self.0.on_process_status(convert::process_status(status))
    }

    fn on_runtime_status<'a>(&self, status: sdk::RuntimeStatus) -> BoxFuture<'a, ()> {
        self.0.on_runtime_status(convert::runtime_status(status))
    }
}

/// Runs the service until it is stopped or the [`VmService`] is dropped, and
/// reports the exit code. Runs on the host thread.
pub async fn serve(
    ctx: Context<Runtime>,
    handler: Box<dyn RuntimeHandler + Send + Sync>,
    serving: Serving,
) {
    let Serving {
        requests,
        stop,
        status,
    } = serving;

    let code = AssertUnwindSafe(run(ctx, handler, requests, stop))
        .catch_unwind()
        .await
        .unwrap_or_else(|_| {
            log::error!("The VM runtime panicked");
            PANICKED
        });
    log::info!("VM runtime service ended with code {code}");
    let _ = status.send(code);
}

async fn run(
    mut ctx: Context<Runtime>,
    handler: Box<dyn RuntimeHandler + Send + Sync>,
    mut requests: mpsc::UnboundedReceiver<Request>,
    mut stop: oneshot::Receiver<()>,
) -> i32 {
    // The runtime starts on the first request, `hello`, which the ExeUnit
    // sends once it listens to the runtime's events. Events of a runtime
    // binary reach it after that too: its server starts sending them when
    // the runtime has started.
    let first = tokio::select! {
        request = requests.recv() => request,
        _ = &mut stop => None,
    };
    let Some(first) = first else {
        log::debug!("VM runtime service ended before its start");
        return 0;
    };

    let mut runtime = Runtime::default();
    let mut emitter = EventEmitter::spawn(Events(handler));
    ctx.emitter = Some(emitter.clone());

    let started = tokio::select! {
        result = runtime.start(&mut ctx) => result,
        _ = &mut stop => {
            log::warn!("VM runtime service stopped while starting");
            stop_vm(&mut runtime, &mut ctx).await;
            return 0;
        }
    };
    let start_error = match started {
        Ok(output) => {
            // As the SDK does: start's output is the first command's stdout.
            if let Some(output) = output {
                emitter.command_stdout(0, output.to_string()).await;
            }
            log::info!("VM runtime started");
            None
        }
        Err(error) => {
            log::error!("Failed to start the runtime: {error}");
            Some(format!("Failed to start the runtime: {error}"))
        }
    };

    let mut shut_down = false;
    {
        let answer = async {
            let mut next = Some(first);
            loop {
                let request = match next.take() {
                    Some(request) => request,
                    None => match requests.recv().await {
                        Some(request) => request,
                        None => break,
                    },
                };
                let (call, reply) = request;
                let result = match &start_error {
                    Some(error) => Err(exe::ErrorResponse::msg(error)),
                    None => {
                        let is_shutdown = matches!(call, Call::Shutdown);
                        let result = handle(&mut runtime, &mut ctx, call).await;
                        shut_down |= is_shutdown && result.is_ok();
                        result
                    }
                };
                let _ = reply.send(result);
            }
        };
        tokio::select! {
            () = answer => log::debug!("VM runtime service dropped"),
            _ = &mut stop => log::debug!("VM runtime service stopped"),
        }
    }

    if start_error.is_some() {
        return START_FAILED;
    }
    if !shut_down {
        stop_vm(&mut runtime, &mut ctx).await;
    }
    0
}

/// Stops the VM of a service that ends without a shutdown request, which a
/// runtime binary leaves to the end of its process.
async fn stop_vm(runtime: &mut Runtime, ctx: &mut Context<Runtime>) {
    log::info!("Stopping the VM");
    match tokio::time::timeout(STOP_TIMEOUT, runtime.stop(ctx)).await {
        Ok(Ok(())) => (),
        Ok(Err(error)) => log::warn!("Stopping the VM failed: {error}"),
        Err(_) => log::warn!("Stopping the VM timed out after {STOP_TIMEOUT:?}"),
    }
}

/// Answers a request, as the SDK's server does.
async fn handle(
    runtime: &mut Runtime,
    ctx: &mut Context<Runtime>,
    call: Call,
) -> Result<Reply, exe::ErrorResponse> {
    let error = |error: ya_runtime_sdk::Error| convert::error(error.into());
    match call {
        Call::Hello => Ok(Reply::Hello(<Runtime as RuntimeDef>::VERSION.to_owned())),
        Call::Run(run) => runtime
            .run_command(convert::run_process(run), RuntimeMode::Server, ctx)
            .await
            .map(|pid| Reply::Run(exe::RunProcessResp { pid }))
            .map_err(error),
        Call::Kill(kill) => runtime
            .kill_command(convert::kill_process(kill), ctx)
            .await
            .map(|()| Reply::Kill)
            .map_err(error),
        Call::Network(network) => runtime
            .join_network(convert::create_network(network), ctx)
            .map_ok(|endpoint| Reply::Network(convert::create_network_resp(&endpoint)))
            .await
            .map_err(error),
        Call::Shutdown => runtime
            .stop(ctx)
            .await
            .map(|()| Reply::Shutdown)
            .map_err(error),
    }
}
