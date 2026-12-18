//! The thread the VM runtime runs on.
//!
//! The ExeUnit runs on actix's single-threaded runtime. The VM runtime keeps
//! the setting it has as a binary: a multi-threaded tokio runtime, entered
//! from a thread that runs the SDK's futures (which are not `Send`) in a
//! `LocalSet`, and `tokio::spawn` for its background tasks. Work is sent to
//! that thread as jobs; results come back over channels.

use std::future::Future;
use std::thread;

use anyhow::{Context as _, anyhow};
use futures::FutureExt;
use futures::channel::oneshot;
use futures::future::LocalBoxFuture;
use tokio::sync::mpsc;

type Job = Box<dyn FnOnce() -> LocalBoxFuture<'static, ()> + Send>;

pub struct Host {
    jobs: mpsc::UnboundedSender<Job>,
}

impl Host {
    pub fn spawn() -> anyhow::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .context("building the VM runtime's tokio runtime")?;
        let (jobs, mut rx) = mpsc::unbounded_channel::<Job>();

        thread::Builder::new()
            .name("vm-runtime".into())
            .spawn(move || {
                let local = tokio::task::LocalSet::new();
                local.block_on(&runtime, async move {
                    while let Some(job) = rx.recv().await {
                        tokio::task::spawn_local(job());
                    }
                });
                // Let started work end once nothing new can arrive.
                runtime.block_on(local);
                log::debug!("VM runtime thread stopped");
            })
            .context("starting the VM runtime thread")?;

        Ok(Self { jobs })
    }

    /// Starts the future made by `job` on the host thread.
    pub fn spawn_local<J>(&self, job: J) -> anyhow::Result<()>
    where
        J: FnOnce() -> LocalBoxFuture<'static, ()> + Send + 'static,
    {
        self.jobs
            .send(Box::new(job))
            .map_err(|_| anyhow!("the VM runtime thread has stopped"))
    }

    /// Runs the future made by `job` on the host thread, to its result.
    pub fn run<T, J>(&self, job: J) -> impl Future<Output = anyhow::Result<T>> + 'static
    where
        T: Send + 'static,
        J: FnOnce() -> LocalBoxFuture<'static, T> + Send + 'static,
    {
        let (tx, rx) = oneshot::channel();
        let spawned = self.spawn_local(move || {
            async move {
                let _ = tx.send(job().await);
            }
            .boxed_local()
        });

        async move {
            spawned?;
            rx.await
                .map_err(|_| anyhow!("the VM runtime dropped the request"))
        }
    }
}
