//! SAMPLE — the store of the application: its passkeys found, listed, written, counted and removed with sea-orm, on
//! the table of `samples/passkeys.sql`. The owner is a number here (`userId`): an owner given as a text is none of
//! its passkeys.

use axum_webauthn::{OwnerId, PasskeyStore, RegistrationInfo};
use sea_orm::{
    ActiveModelBehavior, ActiveModelTrait, ActiveValue, ColumnTrait, DatabaseConnection, EntityTrait, IntoActiveModel,
    ModelTrait, QueryFilter,
};

use super::passkey::{
    ActiveModel as PasskeyActiveModel, Column as PasskeyColumn, Entity as PasskeyEntity, Model as Passkey,
};

pub struct SamplePasskeyStore {
    pub db: DatabaseConnection,
}

impl PasskeyStore for SamplePasskeyStore {
    type Passkey = Passkey;

    async fn get_passkey(&self, credential_id: &str) -> Option<Passkey> {
        PasskeyEntity::find_by_id(credential_id.to_string())
            .one(&self.db)
            .await
            .ok()
            .flatten()
    }

    async fn owner_passkeys(&self, owner_id: &OwnerId) -> Vec<Passkey> {
        match owner_id {
            OwnerId::Number(user_id) => PasskeyEntity::find()
                .filter(PasskeyColumn::UserId.eq(*user_id))
                .all(&self.db)
                .await
                .unwrap_or_default(),
            OwnerId::Text(_) => Vec::new(),
        }
    }

    async fn create_passkey(
        &self,
        owner_id: &OwnerId,
        name: &str,
        user_handle: &str,
        registration: &RegistrationInfo,
    ) -> Option<Passkey> {
        match owner_id {
            OwnerId::Number(user_id) => PasskeyActiveModel {
                id: ActiveValue::Set(registration.id.clone()),
                name: ActiveValue::Set(name.to_string()),
                user_id: ActiveValue::Set(*user_id),
                credential_type: ActiveValue::Set(registration.credential_type.clone()),
                attestation_type: ActiveValue::Set(registration.attestation_type.clone()),
                aaguid: ActiveValue::Set(registration.aaguid.clone()),
                credential_public_key: ActiveValue::Set(registration.credential_public_key.clone()),
                user_handle: ActiveValue::Set(user_handle.to_string()),
                counter: ActiveValue::Set(i32::try_from(registration.counter).unwrap_or(i32::MAX)),
                transports: ActiveValue::Set(registration.transports.join(",")),
                active: ActiveValue::Set(true),
                ..PasskeyActiveModel::new()
            }
            .insert(&self.db)
            .await
            .ok(),
            OwnerId::Text(_) => None,
        }
    }

    async fn save_counter(&self, passkey: &Passkey, counter: u32) -> Option<Passkey> {
        let mut active_model = passkey.clone().into_active_model();

        active_model.counter = ActiveValue::Set(i32::try_from(counter).unwrap_or(i32::MAX));

        active_model.update(&self.db).await.ok()
    }

    async fn delete_passkey(&self, passkey: &Passkey) -> bool {
        passkey
            .clone()
            .delete(&self.db)
            .await
            .is_ok_and(|result| result.rows_affected == 1)
    }
}
