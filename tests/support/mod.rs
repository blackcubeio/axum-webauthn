//! What the tests share: the reference ceremonies of `blackcube/webauthn`, the samples on the test database and on
//! the local Redis, the states that carry a reference challenge. No mock.

#![allow(dead_code)]

#[path = "../../samples/passkey.rs"]
pub mod passkey;
#[path = "../../samples/passkey_device.rs"]
pub mod passkey_device;
#[path = "../../samples/passkey_store.rs"]
pub mod passkey_store;
#[path = "../../samples/redis_challenge_cache.rs"]
pub mod redis_challenge_cache;

use std::sync::LazyLock;

use axum::http::{HeaderMap, HeaderValue};
use axum_webauthn::proto::{AuthenticationState, RegistrationState};
use axum_webauthn::{
    ChallengePurpose, ChallengeState, OwnerId, PasskeyCeremonies, PasskeyChallenges, PendingChallenge, Webauthn,
    WebauthnConfig,
};
use sea_orm::{
    ActiveModelBehavior, ActiveModelTrait, ActiveValue, ConnectionTrait, Database, DatabaseConnection, EntityTrait,
};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::{Mutex, MutexGuard};

use passkey::{ActiveModel as PasskeyActiveModel, Entity as PasskeyEntity, Model as Passkey};
use passkey_store::SamplePasskeyStore;
use redis_challenge_cache::RedisChallengeCache;

/// The owner of the reference keys.
pub const OWNER_ID: i64 = 42;

/// A challenge the reference never issued.
pub const OTHER_CHALLENGE: &str = "b3RoZXItY2hhbGxlbmdl";

/// The reference ceremonies: the constants of `tests/Support/ReferenceCeremonies.php` of `blackcube/webauthn`,
/// exported as JSON. A measurement: never edited to make a test pass.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub struct ReferenceCeremonies {
    pub rp_id: String,
    pub origin: String,
    pub user_id: String,
    pub es256: ReferenceCeremony,
    pub rs256: ReferenceCeremony,
    pub eddsa: ReferenceCeremony,
    pub all: Vec<ReferenceCeremony>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferenceCeremony {
    pub algorithm: String,
    pub algorithm_id: i64,
    pub registration: ReferenceRegistration,
    pub authentication: ReferenceAuthentication,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReferenceRegistration {
    pub options: Value,
    pub response: Value,
    pub credential: ReferenceCredential,
    pub refusals: Value,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferenceCredential {
    pub id: String,
    pub public_key: String,
    pub counter: u32,
    pub transports: Vec<String>,
    pub aaguid: String,
    pub fmt: String,
    pub credential_type: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReferenceAuthentication {
    pub options: Value,
    pub response: Value,
    pub new_counter: u32,
    pub refusals: Value,
}

impl ReferenceCeremony {
    pub fn registration_challenge(&self) -> &str {
        self.registration.options["challenge"].as_str().unwrap_or_default()
    }

    pub fn authentication_challenge(&self) -> &str {
        self.authentication.options["challenge"].as_str().unwrap_or_default()
    }

    /// The ceremonies `webauthn-rs-core` verifies: ES256 and RS256, not EdDSA.
    pub fn is_verified(&self) -> bool {
        self.algorithm != "EdDSA"
    }
}

pub static REFERENCE: LazyLock<ReferenceCeremonies> = LazyLock::new(|| {
    serde_json::from_str(include_str!("reference-ceremonies.data.json")).expect("the reference ceremonies parse")
});

/// The ceremonies the port verifies.
pub fn verified_ceremonies() -> Vec<&'static ReferenceCeremony> {
    REFERENCE
        .all
        .iter()
        .filter(|ceremony| ceremony.is_verified() == true)
        .collect()
}

/// The ceremonies on the reference relying party.
pub fn webauthn() -> Webauthn {
    webauthn_on(&REFERENCE.rp_id, &REFERENCE.origin)
}

pub fn webauthn_on(rp_id: &str, origin: &str) -> Webauthn {
    Webauthn::new(WebauthnConfig {
        rp_id: Some(rp_id.to_string()),
        origin: Some(origin.to_string()),
        ..WebauthnConfig::default()
    })
}

/// The headers of a request to the reference relying party.
pub fn headers() -> HeaderMap {
    let mut headers = HeaderMap::new();

    headers.insert("host", HeaderValue::from_str(&REFERENCE.rp_id).expect("a header value"));

    headers
}

/// The state of an enrolment that issued this challenge: drawn by `webauthn-rs-core`, its challenge replaced by the
/// one of the reference — the state the cache would hold had the options been asked when the reference was captured.
pub fn registration_state(challenge: &str) -> RegistrationState {
    let (_, state) = webauthn()
        .creation_options("NDI", "reference@webauthn.test", "reference", &[], &headers())
        .expect("creation options");

    with_challenge(state, challenge)
}

/// The state of a login that issued this challenge.
pub fn authentication_state(challenge: &str) -> AuthenticationState {
    let (_, state) = webauthn().request_options(&headers()).expect("request options");

    with_challenge(state, challenge)
}

fn with_challenge<T: serde::Serialize + serde::de::DeserializeOwned>(state: T, challenge: &str) -> T {
    let mut value = serde_json::to_value(&state).expect("a state serialises");

    value["challenge"] = Value::String(challenge.to_string());

    serde_json::from_value(value).expect("a state deserialises")
}

/// The cache of the samples on the local Redis, a new connection each time, as two requests would.
pub async fn redis_cache() -> RedisChallengeCache {
    let _ = dotenvy::dotenv();
    let url = std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string());

    RedisChallengeCache::connect(&url)
        .await
        .expect("the local Redis answers")
}

/// The challenges on the local Redis, with this lifetime.
pub async fn passkey_challenges(challenge_ttl: u64) -> PasskeyChallenges<RedisChallengeCache> {
    PasskeyChallenges::new(
        redis_cache().await,
        Webauthn::new(WebauthnConfig {
            rp_id: Some(REFERENCE.rp_id.clone()),
            origin: Some(REFERENCE.origin.clone()),
            challenge_ttl,
            ..WebauthnConfig::default()
        }),
    )
}

/// The ceremonies of the routes: the sample store on this database, the challenges on the local Redis.
pub async fn passkey_ceremonies(db: &DatabaseConnection) -> PasskeyCeremonies<SamplePasskeyStore, RedisChallengeCache> {
    PasskeyCeremonies::new(SamplePasskeyStore { db: db.clone() }, passkey_challenges(120).await)
}

/// Keeps the enrolment challenge of a reference ceremony for this owner, with the user handle of its options, as
/// `enrol_options` would have.
pub async fn keep_enrol_challenge(ceremony: &ReferenceCeremony, owner_id: OwnerId) -> bool {
    let challenge = ceremony.registration_challenge();
    let user_handle = ceremony.registration.options["user"]["id"].as_str().map(str::to_string);
    let pending_challenge = PendingChallenge::new(
        Some(owner_id),
        user_handle,
        ChallengeState::Registration(registration_state(challenge)),
    );

    passkey_challenges(120)
        .await
        .store(challenge, ChallengePurpose::Enrol, &pending_challenge)
        .await
}

/// Keeps the login challenge of a reference ceremony, as `request_options` would have.
pub async fn keep_login_challenge(ceremony: &ReferenceCeremony) -> bool {
    let challenge = ceremony.authentication_challenge();
    let pending_challenge = PendingChallenge::new(
        None,
        None,
        ChallengeState::Authentication(authentication_state(challenge)),
    );

    passkey_challenges(120)
        .await
        .store(challenge, ChallengePurpose::Login, &pending_challenge)
        .await
}

/// The tests of one file share the sample tables: one at a time.
static DATABASE_LOCK: Mutex<()> = Mutex::const_new(());

/// The test database (`DB_URL` of `.env`), the sample tables played again from the statements of `samples/`, and
/// the lock that keeps the other tests of the file away from them.
pub async fn database() -> (DatabaseConnection, MutexGuard<'static, ()>) {
    let guard = DATABASE_LOCK.lock().await;
    let _ = dotenvy::dotenv();
    let url = std::env::var("DB_URL").expect("DB_URL is set: copy .env.example to .env");
    let db = Database::connect(url).await.expect("the test database answers");

    create_sample_table(&db, "passkeys", include_str!("../../samples/passkeys.sql")).await;
    create_sample_table(&db, "passkeyDevices", include_str!("../../samples/passkey-devices.sql")).await;

    (db, guard)
}

async fn create_sample_table(db: &DatabaseConnection, table: &str, sample: &str) {
    let statement = sample
        .lines()
        .filter(|line| line.trim_start().starts_with("--") == false)
        .collect::<Vec<&str>>()
        .join("\n");

    db.execute_unprepared(&format!("DROP TABLE IF EXISTS `{table}`"))
        .await
        .expect("the table is dropped");
    db.execute_unprepared(statement.trim().trim_end_matches(';'))
        .await
        .expect("the sample table is created");
}

/// Stores the key of a reference ceremony as it was enrolled, in place of the one left by a previous test.
pub async fn store_reference_passkey(db: &DatabaseConnection, ceremony: &ReferenceCeremony) -> Passkey {
    let credential = &ceremony.registration.credential;

    PasskeyEntity::delete_by_id(credential.id.clone())
        .exec(db)
        .await
        .expect("the previous key is removed");

    PasskeyActiveModel {
        id: ActiveValue::Set(credential.id.clone()),
        name: ActiveValue::Set(ceremony.algorithm.clone()),
        user_id: ActiveValue::Set(OWNER_ID),
        credential_type: ActiveValue::Set(credential.credential_type.clone()),
        attestation_type: ActiveValue::Set(credential.fmt.clone()),
        aaguid: ActiveValue::Set(Some(credential.aaguid.clone())),
        credential_public_key: ActiveValue::Set(credential.public_key.clone()),
        user_handle: ActiveValue::Set(
            ceremony.registration.options["user"]["id"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        ),
        counter: ActiveValue::Set(credential.counter as i32),
        transports: ActiveValue::Set(credential.transports.join(",")),
        active: ActiveValue::Set(true),
        ..PasskeyActiveModel::new()
    }
    .insert(db)
    .await
    .expect("the reference key is stored")
}

/// The stored key of a reference ceremony, read back.
pub async fn read_passkey(db: &DatabaseConnection, credential_id: &str) -> Option<Passkey> {
    PasskeyEntity::find_by_id(credential_id.to_string())
        .one(db)
        .await
        .expect("the passkeys are read")
}

/// The last byte of a base64url value flipped: a signature that no longer matches.
pub fn alter_last_byte(encoded: &str) -> String {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let mut bytes = URL_SAFE_NO_PAD.decode(encoded).expect("base64url");
    let last = bytes.len() - 1;

    bytes[last] ^= 0xff;

    URL_SAFE_NO_PAD.encode(bytes)
}
