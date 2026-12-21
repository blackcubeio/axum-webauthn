# axum-webauthn — Devices

## Registry

`external-data/combined_aaguid.json`: `{"<aaguid>": {"name": string, "icon_light": data URI | null, "icon_dark": data URI | null}}`, 321 entries; the same bytes as `src/ExternalData/combined_aaguid.json` of `blackcube/webauthn` (`cmp`). Built into the crate: `REGISTRY = include_str!(…)` (`src/devices.rs:18`); parsed into `BTreeMap<String, RegistryEntry>` (`:32`, `read_registry()` `:158-160`).

## PasskeyDevicesRefresh

`PasskeyDevicesRefresh::new(devices: D)` with `D: PasskeyDevices` (`src/devices.rs:100-107`). `refresh(path: &Path) -> Result<RefreshResult, RefreshError>` (`:110-142`).

| Step | Function | Line |
|---|---|---|
| create the directory if missing (`create_dir_all`); `NotWritable` if it is not a writable directory | `writable_directory()` | `:145-155` |
| delete files named `<aaguid>_<light\|dark>.<svg\|png>`, nothing else | `clean_icons()`, `is_icon_file()` | `:163-176`, `:206-220` |
| read the registry | `read_registry()` | `:158-160` |
| decode each data URI (`data:image/svg+xml;base64,` or `data:image/png;base64,`), write `<aaguid>_<variant>.<svg\|png>`, answer the file name or `None` | `write_icon()` | `:180-203` |
| hand the models to the application | `PasskeyDevices::save_devices()` | `:132` |

The icons decode with padding indifferent (`ICON_BASE64`, `:25-28`): four PNG of the registry lack their final `=` (`4e768f2c-…`, `3e078ffd-…`, light and dark); a strict decoder writes 632 icons, the other ports 636. Measured: the 636 files are byte for byte the ones `@blackcube/nestjs-webauthn` writes.

`RefreshResult {removed_icons, written_icons, saved_devices, removed_devices}` (`:62`). `RefreshError` `NotWritable(PathBuf)`, `Icon(io::Error)`, `Registry(serde_json::Error)`, `Devices(String)`, `Display` + `Error` (`:71-93`).

## PasskeyDevices

`trait PasskeyDevices: Send + Sync` (`:53-57`): `save_devices(&[PasskeyDevice]) -> impl Future<Output = Result<u64, String>> + Send` — insert or update these, remove the others, in one transaction; the number removed. `PasskeyDevice {aaguid, name, icon_light: Option<String>, icon_dark: Option<String>}` (`:45`), the icons as file names.

Sample (`samples/passkey_device.rs`): the sea-orm entity of `passkeyDevices` (`:10-23`, dates in UTC in `before_save` `:25-41`); `SamplePasskeyDevices { db }` (`:43`) begins a transaction, `replace()` (`:70`) deletes the rows absent from the list and updates or inserts the others, then commit, or rollback and the error.

## RefreshDevicesCommand

Feature `command`. `#[derive(clap::Args)] struct RefreshDevicesCommand { path: PathBuf }` (`src/command.rs:19-23`). The application adds it to its `Subcommand` as `#[command(name = "webauthn:refreshDevices")] RefreshDevices(RefreshDevicesCommand)`. `run(devices) -> ExitCode` (`:27-45`): prints `Icons removed: n, icons written: n` and `Devices saved: n, devices removed: n`, `ExitCode::SUCCESS`; on an error prints it to stderr, `ExitCode::FAILURE`.

Measured (`tests/refresh_devices_command.rs`): parsed by clap from `["application", "webauthn:refreshDevices", <dir>]`, a directory it creates → `SUCCESS`, 636 files; a path that is a file → `FAILURE`.

## Sample table (samples/passkey-devices.sql)

`aaguid varchar(36) NOT NULL PRIMARY KEY`, `name varchar(255) NOT NULL`, `iconLight varchar(255) DEFAULT NULL`, `iconDark varchar(255) DEFAULT NULL`, `dateCreate datetime NOT NULL`, `dateUpdate datetime DEFAULT NULL` — the DDL of `blackcube/webauthn` on MySQL.

## Display

The AAGUID of the passkey → the `passkeyDevices` row → `name`, `iconLight`/`iconDark` = file names in the directory given to the refresh; the application builds the URL or reads the file. Unknown AAGUID: no device, the passkey still signs in.

## Tests (tests/devices.rs, 3 tests)

Run into `tests/output/`: 321 rows, 636 icon files, each identical to the decoded bytes of the registry, `None` where the registry has none; a row and an icon absent from the registry are removed (`removed_devices` 1, `removed_icons` 637), `notes.txt` is kept; a path that is a file answers `RefreshError::NotWritable`.
