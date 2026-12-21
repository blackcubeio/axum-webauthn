//! SAMPLE — the login of the application: its passkeys found and their counter saved with sea-orm, a refused login
//! answered `401`.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum_webauthn::PasskeyLogin;
use sea_orm::{ActiveModelTrait, ActiveValue, DatabaseConnection, EntityTrait, IntoActiveModel};

use super::passkey::{Entity as PasskeyEntity, Model as Passkey};

pub struct SamplePasskeyLogin {
    pub db: DatabaseConnection,
}

impl PasskeyLogin for SamplePasskeyLogin {
    type Passkey = Passkey;

    async fn get_passkey(&self, credential_id: &str) -> Option<Passkey> {
        PasskeyEntity::find_by_id(credential_id.to_string())
            .one(&self.db)
            .await
            .ok()
            .flatten()
    }

    async fn save_counter(&self, passkey: &Passkey, counter: u32) -> bool {
        let mut active_model = passkey.clone().into_active_model();

        active_model.counter = ActiveValue::Set(i32::try_from(counter).unwrap_or(i32::MAX));

        active_model.update(&self.db).await.is_ok()
    }

    fn refuse(&self) -> Response {
        StatusCode::UNAUTHORIZED.into_response()
    }
}
