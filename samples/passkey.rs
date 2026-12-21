//! SAMPLE — the passkeys of the application, on sea-orm, for the table of `samples/passkeys.sql`. Copy it into the
//! application: the owner column (`userId` here) is its own, as is the foreign key to its users.

use axum_webauthn::{OwnerId, Passkey};
use sea_orm::entity::prelude::*;
use sea_orm::{ActiveValue, ConnectionTrait};

#[sea_orm::model]
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "passkeys", rename_all = "camelCase")]
pub struct Model {
    /// The credential identifier, base64url.
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub name: String,
    /// The owner: the user of the application.
    pub user_id: i64,
    /// `public-key`.
    #[sea_orm(column_name = "type")]
    pub credential_type: String,
    pub attestation_type: String,
    pub aaguid: Option<String>,
    /// The public key as the authenticator gave it (COSE), base64url.
    #[sea_orm(column_type = "Text")]
    pub credential_public_key: String,
    pub user_handle: String,
    pub counter: i32,
    /// The transports, joined by `,`.
    pub transports: String,
    pub active: bool,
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
        let now = chrono::Utc::now().naive_utc();

        if insert == true {
            self.date_create = ActiveValue::Set(now);
        }
        self.date_update = ActiveValue::Set(Some(now));

        Ok(self)
    }
}

impl Passkey for Model {
    fn id(&self) -> &str {
        &self.id
    }

    fn owner_id(&self) -> OwnerId {
        OwnerId::Number(self.user_id)
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn credential_public_key(&self) -> &str {
        &self.credential_public_key
    }

    fn counter(&self) -> u32 {
        u32::try_from(self.counter).unwrap_or(0)
    }

    fn transports(&self) -> &str {
        &self.transports
    }

    fn is_active(&self) -> bool {
        self.active
    }
}
