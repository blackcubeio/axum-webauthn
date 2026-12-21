//! THE COMMAND LINE `webauthn:refreshDevices` (feature `command`): `RefreshDevicesCommand` added to the `Subcommand` of
//! an application, parsed by clap and run on the sample models. A real database, real files, no mock.

mod support;

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use axum_webauthn::RefreshDevicesCommand;
use clap::{Parser, Subcommand};
use support::passkey_device::SamplePasskeyDevices;

/// The command line of an application.
#[derive(Parser)]
struct Application {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[command(name = "webauthn:refreshDevices")]
    RefreshDevices(RefreshDevicesCommand),
}

async fn run(path: &str) -> ExitCode {
    let (db, _lock) = support::database().await;
    let application = Application::try_parse_from(["application", "webauthn:refreshDevices", path]).expect("parsed");

    match application.command {
        Command::RefreshDevices(command) => command.run(SamplePasskeyDevices { db }).await,
    }
}

fn output(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/output")
        .join(name);

    let _ = fs::remove_dir_all(&path);

    path
}

#[tokio::test]
async fn refreshes_the_catalogue_into_a_directory_it_creates() {
    let path = output("commandDevices");

    assert_eq!(run(&path.to_string_lossy()).await, ExitCode::SUCCESS);
    assert_eq!(fs::read_dir(&path).expect("the icons").count(), 636);
}

#[tokio::test]
async fn fails_on_a_path_that_is_a_file() {
    let path = output("commandDevicesFile");

    fs::create_dir_all(&path).expect("the directory");
    fs::write(path.join("file.txt"), "a file").expect("a file");

    assert_eq!(run(&path.join("file.txt").to_string_lossy()).await, ExitCode::FAILURE);
}
