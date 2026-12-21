//! SAMPLE — the catalogue of authenticator models, on sea-orm, for the table of `samples/passkey-devices.sql`: the
//! entity, and the models of a refresh saved in one transaction.

use std::collections::HashMap;

use axum_webauthn::{PasskeyDevice, PasskeyDevices};
use sea_orm::entity::prelude::*;
use sea_orm::{ActiveValue, ConnectionTrait, DatabaseConnection, IntoActiveModel, TransactionTrait};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "passkeyDevices", rename_all = "camelCase")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub aaguid: String,
    pub name: String,
    /// The file name of the light icon, in the directory of the refresh.
    pub icon_light: Option<String>,
    /// The file name of the dark icon.
    pub icon_dark: Option<String>,
    pub date_create: DateTime,
    pub date_update: Option<DateTime>,
}

#[async_trait::async_trait]
impl ActiveModelBehavior for ActiveModel {
    /// The dates: both set on insert, `dateUpdate` on each update.
    async fn before_save<C>(mut self, _db: &C, insert: bool) -> Result<Self, DbErr>
    where
        C: ConnectionTrait,
    {
        let now = chrono::Local::now().naive_local();

        if insert == true {
            self.date_create = ActiveValue::Set(now);
        }
        self.date_update = ActiveValue::Set(Some(now));

        Ok(self)
    }
}

pub struct SamplePasskeyDevices {
    pub db: DatabaseConnection,
}

impl PasskeyDevices for SamplePasskeyDevices {
    async fn save_devices(&self, devices: &[PasskeyDevice]) -> Result<u64, String> {
        let transaction = self.db.begin().await.map_err(|error| error.to_string())?;
        let saved = Self::replace(&transaction, devices).await;

        match saved {
            Ok(removed_devices) => {
                transaction.commit().await.map_err(|error| error.to_string())?;
                Ok(removed_devices)
            }
            Err(error) => {
                transaction
                    .rollback()
                    .await
                    .map_err(|rollback_error| rollback_error.to_string())?;
                Err(error.to_string())
            }
        }
    }
}

impl SamplePasskeyDevices {
    /// The models gone from the registry removed, the others inserted or updated: the number removed.
    async fn replace<C: ConnectionTrait>(db: &C, devices: &[PasskeyDevice]) -> Result<u64, DbErr> {
        let mut existing_models = HashMap::new();
        let mut removed_devices = 0;

        for model in Entity::find().all(db).await? {
            if devices.iter().any(|device| device.aaguid == model.aaguid) == true {
                existing_models.insert(model.aaguid.clone(), model);
            } else {
                model.delete(db).await?;
                removed_devices += 1;
            }
        }

        for device in devices {
            match existing_models.remove(&device.aaguid) {
                Some(model) => {
                    let mut active_model = model.into_active_model();
                    active_model.name = ActiveValue::Set(device.name.clone());
                    active_model.icon_light = ActiveValue::Set(device.icon_light.clone());
                    active_model.icon_dark = ActiveValue::Set(device.icon_dark.clone());
                    active_model.update(db).await?;
                }
                None => {
                    ActiveModel {
                        aaguid: ActiveValue::Set(device.aaguid.clone()),
                        name: ActiveValue::Set(device.name.clone()),
                        icon_light: ActiveValue::Set(device.icon_light.clone()),
                        icon_dark: ActiveValue::Set(device.icon_dark.clone()),
                        ..ActiveModel::new()
                    }
                    .insert(db)
                    .await?;
                }
            }
        }

        Ok(removed_devices)
    }
}
