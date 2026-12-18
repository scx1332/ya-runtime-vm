//! yagna's ExeUnit supervisor with the VM runtime linked in.
//!
//! The command line is the ExeUnit's. `--binary` must still name an existing
//! file, as for the ExeUnit, but it is not run: the VM runtime in this
//! executable takes its place. The runtime's files (`runtime/` with the
//! guest kernel and initramfs) are looked up next to this executable, as next
//! to the runtime binary.

mod convert;
mod host;
mod service;
mod vm;

use std::rc::Rc;

use structopt::StructOpt;

use ya_exe_unit::logger::{start_file_logger, start_logger};
use ya_exe_unit::{Cli, run_linked};

use crate::vm::VmRuntime;

#[actix_rt::main]
async fn main() {
    let panic_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |e| {
        log::error!("ExeUnit Supervisor panic: {e}");
        panic_hook(e)
    }));

    if let Err(error) = start_file_logger() {
        start_logger().expect("Failed to start logging");
        log::warn!("Using fallback logging due to an error: {:?}", error);
    };

    dotenv::dotenv().ok();

    let cli: Cli = Cli::from_args();

    std::process::exit(match run_linked(cli, Rc::new(VmRuntime::default())).await {
        Ok(_) => 0,
        Err(error) => {
            log::error!("{}", error);
            1
        }
    })
}
