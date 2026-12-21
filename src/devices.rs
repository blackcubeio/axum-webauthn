//! The catalogue of authenticator models, from the AAGUID registry shipped in the crate: the icons written in a
//! directory, the models saved by the application ([`PasskeyDevices`]).

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use serde::{Deserialize, Serialize};

/// The AAGUID registry (`external-data/combined_aaguid.json`, the one of `blackcube/webauthn`): AAGUID →
/// `{name, icon_light, icon_dark}`, the icons as data URIs. Built into the crate.
pub const REGISTRY: &str = include_str!("../external-data/combined_aaguid.json");

const SVG_DATA_PREFIX: &str = "data:image/svg+xml;base64,";
const PNG_DATA_PREFIX: &str = "data:image/png;base64,";

/// The base64 of the icons, padded or not: four PNG of the registry lack their final `=`, and the other ports decode
/// them (the 636 icons of `blackcube/webauthn`).
const ICON_BASE64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// An entry of the registry.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RegistryEntry {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub icon_light: Option<String>,
    #[serde(default)]
    pub icon_dark: Option<String>,
}

/// A model of authenticator, as the passkeyDevices table stores it: the icons are file names in the directory of the
/// refresh, `None` when the registry has none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyDevice {
    pub aaguid: String,
    pub name: String,
    pub icon_light: Option<String>,
    pub icon_dark: Option<String>,
}

/// WHERE THE APPLICATION KEEPS THE MODELS — its passkeyDevices table (`samples/passkey_device.rs`, sea-orm).
pub trait PasskeyDevices: Send + Sync {
    /// Saves these models (inserted or updated) and removes the ones that are not among them, in one transaction:
    /// the number of models removed, or the error, nothing changed.
    fn save_devices(&self, devices: &[PasskeyDevice]) -> impl Future<Output = Result<u64, String>> + Send;
}

/// What a refresh did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshResult {
    pub removed_icons: u64,
    pub written_icons: u64,
    pub saved_devices: u64,
    pub removed_devices: u64,
}

/// Why a refresh failed.
#[derive(Debug)]
pub enum RefreshError {
    /// The directory cannot be created or written.
    NotWritable(PathBuf),
    /// An icon could not be removed or written.
    Icon(io::Error),
    /// The registry does not parse.
    Registry(serde_json::Error),
    /// The application did not save the models.
    Devices(String),
}

impl fmt::Display for RefreshError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RefreshError::NotWritable(path) => write!(formatter, "The directory {} cannot be written", path.display()),
            RefreshError::Icon(error) => write!(formatter, "An icon cannot be written: {error}"),
            RefreshError::Registry(error) => write!(formatter, "The registry cannot be read: {error}"),
            RefreshError::Devices(error) => write!(formatter, "The models cannot be saved: {error}"),
        }
    }
}

impl std::error::Error for RefreshError {}

/// REFRESHES THE CATALOGUE — what the `RefreshDevicesCommand` of `blackcube/webauthn` does: the icons are written as
/// `<aaguid>_<light|dark>.<svg|png>` in the directory given, the application saves the name and the icon files of
/// each model, and the models gone from the registry are removed, with their icons. The other files of the directory
/// are left as they are. The command line runs it (`RefreshDevicesCommand`, feature `command`); an application
/// without command line calls [`refresh`](PasskeyDevicesRefresh::refresh) itself.
pub struct PasskeyDevicesRefresh<D: PasskeyDevices> {
    devices: D,
}

impl<D: PasskeyDevices> PasskeyDevicesRefresh<D> {
    pub fn new(devices: D) -> PasskeyDevicesRefresh<D> {
        PasskeyDevicesRefresh { devices }
    }

    /// Refreshes the catalogue, its icons written in this directory.
    pub async fn refresh(&self, path: &Path) -> Result<RefreshResult, RefreshError> {
        Self::writable_directory(path)?;
        let removed_icons = Self::clean_icons(path)?;
        let registry = Self::read_registry()?;
        let mut devices = Vec::with_capacity(registry.len());
        let mut written_icons = 0;

        for (aaguid, entry) in &registry {
            let icon_light = Self::write_icon(path, aaguid, "light", entry.icon_light.as_deref())?;
            let icon_dark = Self::write_icon(path, aaguid, "dark", entry.icon_dark.as_deref())?;

            written_icons += u64::from(icon_light.is_some()) + u64::from(icon_dark.is_some());
            devices.push(PasskeyDevice {
                aaguid: aaguid.clone(),
                name: entry.name.clone().unwrap_or_default(),
                icon_light,
                icon_dark,
            });
        }

        let removed_devices = self
            .devices
            .save_devices(&devices)
            .await
            .map_err(RefreshError::Devices)?;

        Ok(RefreshResult {
            removed_icons,
            written_icons,
            saved_devices: devices.len() as u64,
            removed_devices,
        })
    }

    /// The directory exists, or is created, and can be written.
    pub fn writable_directory(path: &Path) -> Result<(), RefreshError> {
        let not_writable = || RefreshError::NotWritable(path.to_path_buf());

        fs::create_dir_all(path).map_err(|_| not_writable())?;
        let metadata = fs::metadata(path).map_err(|_| not_writable())?;

        match metadata.is_dir() == true && metadata.permissions().readonly() == false {
            true => Ok(()),
            false => Err(not_writable()),
        }
    }

    /// The registry, AAGUID → entry.
    pub fn read_registry() -> Result<BTreeMap<String, RegistryEntry>, RefreshError> {
        serde_json::from_str(REGISTRY).map_err(RefreshError::Registry)
    }

    /// Removes the icons written by a previous run, and only them.
    pub fn clean_icons(path: &Path) -> Result<u64, RefreshError> {
        let mut removed_icons = 0;

        for entry in fs::read_dir(path).map_err(RefreshError::Icon)? {
            let entry = entry.map_err(RefreshError::Icon)?;

            if Self::is_icon_file(&entry.file_name().to_string_lossy()) == true {
                fs::remove_file(entry.path()).map_err(RefreshError::Icon)?;
                removed_icons += 1;
            }
        }

        Ok(removed_icons)
    }

    /// Writes one icon of the registry and returns its file name, `None` when the registry has no SVG nor PNG for
    /// it.
    pub fn write_icon(
        path: &Path,
        aaguid: &str,
        variant: &str,
        data_uri: Option<&str>,
    ) -> Result<Option<String>, RefreshError> {
        let icon = match data_uri {
            Some(uri) if uri.starts_with(SVG_DATA_PREFIX) == true => Some(("svg", &uri[SVG_DATA_PREFIX.len()..])),
            Some(uri) if uri.starts_with(PNG_DATA_PREFIX) == true => Some(("png", &uri[PNG_DATA_PREFIX.len()..])),
            _ => None,
        };
        let mut icon_file_name = None;

        if let Some((extension, bytes)) = icon
            .and_then(|(extension, base64_icon)| ICON_BASE64.decode(base64_icon).ok().map(|bytes| (extension, bytes)))
        {
            let file_name = format!("{aaguid}_{variant}.{extension}");

            fs::write(path.join(&file_name), bytes).map_err(RefreshError::Icon)?;
            icon_file_name = Some(file_name);
        }

        Ok(icon_file_name)
    }

    /// `<aaguid>_<light|dark>.<svg|png>`, the name of an icon written by a refresh.
    pub fn is_icon_file(file_name: &str) -> bool {
        let parts = file_name.split_once('_');

        match parts.and_then(|(aaguid, rest)| {
            rest.split_once('.')
                .map(|(variant, extension)| (aaguid, variant, extension))
        }) {
            Some((aaguid, variant, extension)) => {
                Self::is_aaguid(aaguid) == true
                    && (variant == "light" || variant == "dark")
                    && (extension == "svg" || extension == "png")
            }
            None => false,
        }
    }

    fn is_aaguid(text: &str) -> bool {
        let groups = text.split('-').map(str::len).collect::<Vec<usize>>();

        groups == [8, 4, 4, 4, 12]
            && text
                .chars()
                .all(|character| character == '-' || character.is_ascii_digit() || ('a'..='f').contains(&character))
    }
}
