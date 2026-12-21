# Devices

Each passkey carries the AAGUID of its authenticator model (`aaguid`). The catalogue turns it into a name and two
icons, light and dark, from the AAGUID registry built into the crate (`external-data/combined_aaguid.json`, the one of
`blackcube/webauthn`, `REGISTRY`): 321 models.

## The refresh

`PasskeyDevicesRefresh::new(devices).refresh(path)`:

1. creates the directory if missing, and refuses one that cannot be written (`RefreshError::NotWritable`);
2. removes the icons of a previous run — the files named `<aaguid>_<light|dark>.<svg|png>`, nothing else;
3. writes the icons of the registry, SVG or PNG as the registry gives them (636 files);
4. hands the models to the application (`PasskeyDevices::save_devices`), which saves them and removes the ones gone
   from the registry, in one transaction.

It answers `RefreshResult` (`removed_icons`, `written_icons`, `saved_devices`, `removed_devices`) or a `RefreshError`.
Run it at deployment and when the crate is updated. The other files of the directory are left as they are.

## What the application writes

```rust
pub trait PasskeyDevices: Send + Sync {
    /// saves these models and removes the others, in one transaction: the number removed
    fn save_devices(&self, devices: &[PasskeyDevice]) -> impl Future<Output = Result<u64, String>> + Send;
}
```

`samples/passkey_device.rs` implements it with sea-orm on the table of `samples/passkey-devices.sql`:

| Column | Type | Content |
|---|---|---|
| `aaguid` | `varchar(36)`, primary key | the model |
| `name` | `varchar(255)` | its name |
| `iconLight`, `iconDark` | `varchar(255)`, null | the file names of its icons in the directory |
| `dateCreate`, `dateUpdate` | `datetime` | set by the model |

## The command line

With the feature `command`, `RefreshDevicesCommand` is a clap `Args` (`path`, the directory). The application adds it
to its own `Subcommand`, under the name of the other ports:

```rust
#[derive(clap::Subcommand)]
enum Command {
    #[command(name = "webauthn:refreshDevices")]
    RefreshDevices(axum_webauthn::RefreshDevicesCommand),
}

// in main
Command::RefreshDevices(command) => command.run(SamplePasskeyDevices { db }).await,
```

```bash
application webauthn:refreshDevices public/passkey-devices
```

`run()` prints the counts and answers `ExitCode::SUCCESS`, or prints the error and answers `ExitCode::FAILURE`.

## Showing the model of a passkey

```rust
let device = passkey_device::Entity::find_by_id(aaguid).one(&db).await?;   // name, icon_light, icon_dark
```

The icons are file names: served from the directory of the refresh (a public directory, or a route of the
application). A passkey with no AAGUID, or one the registry does not know, has no device: it still signs in.
