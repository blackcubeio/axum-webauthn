//! THE CATALOGUE OF MODELS of blackcube/webauthn — the tests of its `RefreshDevicesCommandCest`, on the sample models:
//! the registry shipped in the crate written as icons in a directory and as rows in the sample table. A real
//! database, real files, no mock.

mod support;

use std::fs;
use std::path::PathBuf;

use axum_webauthn::{PasskeyDevicesRefresh, RefreshError};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sea_orm::{ActiveModelBehavior, ActiveModelTrait, ActiveValue, EntityTrait, PaginatorTrait};
use support::passkey_device::{ActiveModel as DeviceActiveModel, Entity as DeviceEntity, SamplePasskeyDevices};

const GONE_AAGUID: &str = "ffffffff-ffff-ffff-ffff-ffffffffffff";

/// An empty directory for the icons.
fn icon_directory(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/output")
        .join(name);

    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).expect("the icon directory");

    path
}

fn icon_bytes(data_uri: &str) -> Vec<u8> {
    let base64_icon = data_uri
        .split_once(";base64,")
        .map(|(_, icon)| icon)
        .unwrap_or_default();
    let padding = "=".repeat((4 - base64_icon.len() % 4) % 4);

    STANDARD
        .decode(format!("{base64_icon}{padding}"))
        .expect("the icon of the registry decodes")
}

#[tokio::test]
async fn imports_the_registry_the_models_and_their_icons_byte_for_byte() {
    let (db, _lock) = support::database().await;
    let path = icon_directory("passkeyDevices");
    let registry = PasskeyDevicesRefresh::<SamplePasskeyDevices>::read_registry().expect("the registry");
    let result = PasskeyDevicesRefresh::new(SamplePasskeyDevices { db: db.clone() })
        .refresh(&path)
        .await
        .expect("the refresh runs");
    let icon_count = registry
        .values()
        .map(|entry| u64::from(entry.icon_light.is_some()) + u64::from(entry.icon_dark.is_some()))
        .sum::<u64>();

    assert_eq!(result.saved_devices, 321);
    assert_eq!(result.written_icons, 636);
    assert_eq!(result.written_icons, icon_count);
    assert_eq!(result.removed_devices, 0);
    assert_eq!(DeviceEntity::find().count(&db).await.ok(), Some(321));
    assert_eq!(fs::read_dir(&path).expect("the icons").count(), 636);

    for model in DeviceEntity::find().all(&db).await.expect("the models") {
        let entry = &registry[&model.aaguid];

        assert_eq!(model.name, entry.name.clone().unwrap_or_default());
        for (file_name, data_uri) in [
            (&model.icon_light, &entry.icon_light),
            (&model.icon_dark, &entry.icon_dark),
        ] {
            match (file_name, data_uri) {
                (Some(file_name), Some(data_uri)) => {
                    assert_eq!(
                        fs::read(path.join(file_name)).expect("the icon file"),
                        icon_bytes(data_uri)
                    );
                }
                (None, None) => {}
                _ => panic!("{}: the icon and the registry disagree", model.aaguid),
            }
        }
    }
}

#[tokio::test]
async fn removes_the_models_gone_from_the_registry_and_their_icons_keeps_the_other_files() {
    let (db, _lock) = support::database().await;
    let path = icon_directory("passkeyDevicesGone");
    let refresh = PasskeyDevicesRefresh::new(SamplePasskeyDevices { db: db.clone() });

    refresh.refresh(&path).await.expect("the first refresh");
    DeviceActiveModel {
        aaguid: ActiveValue::Set(GONE_AAGUID.to_string()),
        name: ActiveValue::Set("Gone".to_string()),
        icon_light: ActiveValue::Set(Some(format!("{GONE_AAGUID}_light.svg"))),
        icon_dark: ActiveValue::Set(None),
        ..DeviceActiveModel::new()
    }
    .insert(&db)
    .await
    .expect("a model gone from the registry");
    fs::write(path.join(format!("{GONE_AAGUID}_light.svg")), "<svg/>").expect("its icon");
    fs::write(path.join("notes.txt"), "kept").expect("another file");
    let result = refresh.refresh(&path).await.expect("the second refresh");

    assert_eq!(result.removed_devices, 1);
    assert_eq!(result.removed_icons, 637);
    assert_eq!(result.written_icons, 636);
    assert!(
        DeviceEntity::find_by_id(GONE_AAGUID.to_string())
            .one(&db)
            .await
            .expect("read")
            .is_none()
    );
    assert!(path.join(format!("{GONE_AAGUID}_light.svg")).exists() == false);
    assert_eq!(fs::read_to_string(path.join("notes.txt")).ok().as_deref(), Some("kept"));
}

#[tokio::test]
async fn fails_on_a_path_that_is_a_file() {
    let (db, _lock) = support::database().await;
    let path = icon_directory("passkeyDevicesFile").join("file.txt");

    fs::write(&path, "a file").expect("a file");
    let result = PasskeyDevicesRefresh::new(SamplePasskeyDevices { db })
        .refresh(&path)
        .await;

    assert!(matches!(result, Err(RefreshError::NotWritable(_))));
}
