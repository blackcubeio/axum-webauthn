//! The command line `webauthn:refreshDevices` (feature `command`): a clap `Args` the application adds to its own
//! `Subcommand`.

use std::path::PathBuf;
use std::process::ExitCode;

use crate::devices::{PasskeyDevices, PasskeyDevicesRefresh};

/// REFRESHES THE CATALOGUE OF AUTHENTICATOR MODELS — the `RefreshDevicesCommand` of `blackcube/webauthn`. The
/// application gives it its name in its own `Subcommand`:
///
/// ```ignore
/// #[derive(clap::Subcommand)]
/// enum Command {
///     #[command(name = "webauthn:refreshDevices")]
///     RefreshDevices(axum_webauthn::RefreshDevicesCommand),
/// }
/// ```
#[derive(Debug, Clone, clap::Args)]
pub struct RefreshDevicesCommand {
    /// The directory the icons are written in (created when missing)
    pub path: PathBuf,
}

impl RefreshDevicesCommand {
    /// Runs the refresh with the models of the application: `0`, or `1` when it failed.
    pub async fn run<D: PasskeyDevices>(&self, devices: D) -> ExitCode {
        match PasskeyDevicesRefresh::new(devices).refresh(&self.path).await {
            Ok(result) => {
                println!(
                    "Icons removed: {}, icons written: {}",
                    result.removed_icons, result.written_icons
                );
                println!(
                    "Devices saved: {}, devices removed: {}",
                    result.saved_devices, result.removed_devices
                );
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        }
    }
}
