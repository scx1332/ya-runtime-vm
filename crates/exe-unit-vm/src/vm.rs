//! The VM runtime as the ExeUnit's linked runtime.

use std::cell::OnceCell;
use std::ffi::OsString;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;

use anyhow::anyhow;
use futures::FutureExt;
use futures::future::LocalBoxFuture;
use structopt::StructOpt;
use structopt::clap;

use ya_exe_unit::runtime::linked::{LinkedOutput, LinkedRuntime, ProcessService};
use ya_runtime_api::server::RuntimeHandler;
use ya_runtime_sdk::cli::{Command, CommandCli};
use ya_runtime_sdk::env::Env;
use ya_runtime_sdk::runtime_api::server::proto::output::Type;
use ya_runtime_sdk::runtime_api::server::proto::{Output, request::RunProcess};
use ya_runtime_sdk::{Context, Runtime as _, RuntimeDef, RuntimeMode, serialize};
use ya_runtime_vm::Runtime;

use crate::host::Host;
use crate::service::{self, VmService};

type Cli = <Runtime as RuntimeDef>::Cli;

/// Runs the VM runtime's commands on a [`Host`] thread, started with the
/// first command.
#[derive(Default)]
pub struct VmRuntime {
    host: OnceCell<Host>,
}

impl VmRuntime {
    fn host(&self) -> anyhow::Result<&Host> {
        if let Some(host) = self.host.get() {
            return Ok(host);
        }
        let host = Host::spawn()?;
        Ok(self.host.get_or_init(|| host))
    }
}

impl LinkedRuntime for VmRuntime {
    fn command(
        &self,
        _work_dir: Option<PathBuf>,
        args: Vec<OsString>,
    ) -> LocalBoxFuture<'static, anyhow::Result<LinkedOutput>> {
        let host = match self.host() {
            Ok(host) => host,
            Err(error) => return futures::future::err(error).boxed_local(),
        };
        host.run(move || {
            AssertUnwindSafe(command(args))
                .catch_unwind()
                .map(|result| {
                    result.unwrap_or_else(|panic| LinkedOutput {
                        // As a runtime binary that panicked.
                        code: 101,
                        stderr: format!("The VM runtime panicked: {}\n", panic_message(&*panic))
                            .into_bytes(),
                        ..Default::default()
                    })
                })
                .boxed_local()
        })
        .boxed_local()
    }

    fn start(
        &self,
        _work_dir: PathBuf,
        args: Vec<OsString>,
        handler: Box<dyn RuntimeHandler + Send + Sync>,
    ) -> LocalBoxFuture<'static, anyhow::Result<ProcessService>> {
        let result = (|| {
            let cli = parse_cli(args).map_err(|error| anyhow!("{}", error.message))?;
            if !matches!(cli.command(), Command::Start { .. }) {
                anyhow::bail!("not a start command: {:?}", cli.command());
            }
            let (service, serving) = VmService::new();
            self.host()?.spawn_local(move || {
                async move {
                    match context(cli) {
                        Ok(ctx) => service::serve(ctx, handler, serving).await,
                        // The service's requests then fail, as of a runtime
                        // binary that ended at once.
                        Err(error) => log::error!("VM runtime context: {error:#}"),
                    }
                }
                .boxed_local()
            })?;
            Ok(ProcessService::new(service))
        })();
        futures::future::ready(result).boxed_local()
    }
}

fn panic_message(panic: &(dyn std::any::Any + Send)) -> &str {
    panic
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("unknown cause")
}

/// Parses a runtime binary's command line (without the binary), as the SDK
/// does, but returns errors instead of ending the process.
fn parse_cli(args: Vec<OsString>) -> Result<Cli, clap::Error> {
    let app = Cli::clap()
        .name(<Runtime as RuntimeDef>::NAME)
        .version(<Runtime as RuntimeDef>::VERSION);
    let argv = std::iter::once(OsString::from(<Runtime as RuntimeDef>::NAME)).chain(args);
    Ok(Cli::from_clap(&app.get_matches_from_safe(argv)?))
}

/// The SDK's default environment, with a command line parsed already.
struct LinkedEnv {
    cli: Option<Cli>,
}

impl Env<Cli> for LinkedEnv {
    fn args(&self) -> Box<dyn Iterator<Item = String>> {
        Box::new(std::iter::empty())
    }

    fn cli(&mut self, _name: &str, _version: &str) -> anyhow::Result<Cli> {
        self.cli
            .take()
            .ok_or_else(|| anyhow!("command line already taken"))
    }
}

fn context(cli: Cli) -> anyhow::Result<Context<Runtime>> {
    Context::try_with(LinkedEnv { cli: Some(cli) })
}

/// A command of the runtime binary, with what it would print and its exit
/// code.
async fn command(args: Vec<OsString>) -> LinkedOutput {
    let cli = match parse_cli(args) {
        Ok(cli) => cli,
        // As clap's own exit: help and version go to stdout.
        Err(error) if error.use_stderr() => {
            return LinkedOutput {
                code: 1,
                stderr: format!("{}\n", error.message).into_bytes(),
                ..Default::default()
            };
        }
        Err(error) => {
            return LinkedOutput {
                stdout: format!("{}\n", error.message).into_bytes(),
                ..Default::default()
            };
        }
    };

    let mut output = LinkedOutput::default();
    if let Err(error) = run_command(cli, &mut output.stdout).await {
        // As `main` returning an error.
        output.code = 1;
        output.stderr = format!("Error: {error:?}\n").into_bytes();
    }
    output
}

/// The SDK's handling of a command that ends, writing to `stdout`.
async fn run_command(cli: Cli, stdout: &mut Vec<u8>) -> anyhow::Result<()> {
    let mut ctx = context(cli)?;
    let mut runtime = Runtime::default();

    match ctx.cli.command().clone() {
        Command::Deploy { .. } => {
            let deployment = match runtime.deploy(&mut ctx).await? {
                Some(deployment) => deployment,
                None => serialize::json::json!({
                    "startMode": match <Runtime as ya_runtime_sdk::Runtime>::MODE {
                        RuntimeMode::Server => "blocking",
                        RuntimeMode::Command => "empty",
                    },
                    "valid": {"Ok": ""},
                    "vols": []
                }),
            };
            stdout.extend(deployment.to_string().into_bytes());
        }
        Command::Start { .. } => anyhow::bail!("start runs as a service"),
        Command::Run { mut args } => {
            if args.is_empty() {
                anyhow::bail!("not enough arguments");
            }
            let bin = args.remove(0);
            let capture = Some(Output {
                r#type: Some(Type::AtEnd(40960)),
            });
            let command = RunProcess {
                bin,
                args,
                work_dir: ctx
                    .cli
                    .workdir()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string(),
                stdout: capture.clone(),
                stderr: capture,
            };
            let pid = runtime
                .run_command(command, RuntimeMode::Command, &mut ctx)
                .await?;
            if let RuntimeMode::Server = <Runtime as ya_runtime_sdk::Runtime>::MODE {
                stdout.extend(serialize::json::json!(pid).to_string().into_bytes());
            }
        }
        Command::OfferTemplate { .. } => Runtime::offer_to(&ctx, &mut *stdout).await?,
        Command::Test { .. } => Runtime::test_to(&ctx, &mut *stdout).await?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_like_the_binary() {
        let cli = parse_cli(args(&[
            "--workdir",
            "/w",
            "--task-package",
            "/p",
            "--cpu-cores",
            "2",
            "deploy",
        ]))
        .unwrap();
        assert_eq!(cli.workdir(), Some(PathBuf::from("/w")));
        assert!(matches!(cli.command(), Command::Deploy { .. }));

        // As the ExeUnit's `start` with `start-entrypoint` in its arguments.
        let start = ["-w", "/w", "-t", "/p", "--mem-gib", "1", "start"];
        let cli = parse_cli(args(&[&start[..], &["start-entrypoint"]].concat())).unwrap();
        assert_eq!(
            cli.command(),
            &Command::Start {
                args: vec!["start-entrypoint".into()]
            }
        );
    }

    #[test]
    fn errors_do_not_exit() {
        let error = parse_cli(args(&["--no-such-option", "deploy"]))
            .err()
            .unwrap();
        assert!(error.use_stderr());
        let help = parse_cli(args(&["--help"])).err().unwrap();
        assert!(!help.use_stderr());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn command_output_of_errors() {
        let output = command(args(&["--no-such-option", "deploy"])).await;
        assert_eq!(output.code, 1);
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());

        let output = command(args(&["--help"])).await;
        assert_eq!(output.code, 0);
        assert!(String::from_utf8_lossy(&output.stdout).contains("offer-template"));
    }
}
