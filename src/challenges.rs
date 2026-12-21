//! The challenges of the ceremonies: drawn by `webauthn-rs-core` with the options, kept in the cache of the
//! application with the state that verifies the answer, served once.

use std::future::Future;
use std::time::Duration;

use axum::http::HeaderMap;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use webauthn_rs_core::proto::{
    AuthenticationState, PublicKeyCredentialCreationOptions, PublicKeyCredentialRequestOptions, RegistrationState,
};

use crate::webauthn::{EnrolledCredential, Webauthn};

/// The prefix of the cache keys, the one of `blackcube/webauthn`: `webauthn_challenge_<purpose>_<sha256>`.
pub const CACHE_KEY_PREFIX: &str = "webauthn_challenge_";

/// What a challenge was issued for: a challenge of one purpose is not served for the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChallengePurpose {
    Enrol,
    Login,
}

impl ChallengePurpose {
    pub fn as_str(&self) -> &'static str {
        match self {
            ChallengePurpose::Enrol => "enrol",
            ChallengePurpose::Login => "login",
        }
    }
}

/// The owner a challenge was issued for: a number or a text (a uuid), as the owner column of the application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OwnerId {
    Number(i64),
    Text(String),
}

impl From<i64> for OwnerId {
    fn from(owner_id: i64) -> OwnerId {
        OwnerId::Number(owner_id)
    }
}

impl From<String> for OwnerId {
    fn from(owner_id: String) -> OwnerId {
        OwnerId::Text(owner_id)
    }
}

impl From<&str> for OwnerId {
    fn from(owner_id: &str) -> OwnerId {
        OwnerId::Text(owner_id.to_string())
    }
}

/// THE CACHE OF THE APPLICATION, where the challenges wait for their answer. It must outlive the request (Redis, a
/// database): a cache in the memory of one process loses the challenge as soon as the answer reaches another one.
/// The samples implement it on Redis (`samples/redis_challenge_cache.rs`).
pub trait ChallengeCache: Send + Sync + 'static {
    /// Writes the value under the key for `ttl`; `false` when it was not written.
    fn set(&self, key: &str, value: String, ttl: Duration) -> impl Future<Output = bool> + Send;

    /// The value under the key, `None` when there is none (never written, expired, deleted).
    fn get(&self, key: &str) -> impl Future<Output = Option<String>> + Send;

    /// Removes the key; `false` when it could not be removed.
    fn delete(&self, key: &str) -> impl Future<Output = bool> + Send;
}

/// The state `webauthn-rs-core` verifies an answer with, by ceremony.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ChallengeState {
    Registration(RegistrationState),
    Authentication(AuthenticationState),
}

/// A challenge taken from the cache: its owner and the user handle of its options (the user the enrolment was issued
/// for, `None` for a login), and the state that verifies its answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingChallenge {
    user_id: Option<OwnerId>,
    #[serde(default)]
    user_handle: Option<String>,
    state: ChallengeState,
}

impl PendingChallenge {
    pub fn new(user_id: Option<OwnerId>, user_handle: Option<String>, state: ChallengeState) -> PendingChallenge {
        PendingChallenge {
            user_id,
            user_handle,
            state,
        }
    }

    /// The owner given when the challenge was issued; the caller compares it with the signed-in user at enrolment.
    pub fn user_id(&self) -> Option<&OwnerId> {
        self.user_id.as_ref()
    }

    /// The user handle of the enrolment options, base64url: what the passkey stores. `None` for a login.
    pub fn user_handle(&self) -> Option<&str> {
        self.user_handle.as_deref()
    }

    /// The state of an enrolment, `None` for a login.
    pub fn registration_state(&self) -> Option<&RegistrationState> {
        match &self.state {
            ChallengeState::Registration(state) => Some(state),
            ChallengeState::Authentication(_) => None,
        }
    }

    /// The state of a login, `None` for an enrolment.
    pub fn authentication_state(&self) -> Option<&AuthenticationState> {
        match &self.state {
            ChallengeState::Authentication(state) => Some(state),
            ChallengeState::Registration(_) => None,
        }
    }
}

/// THE CHALLENGES — the `PasskeyChallenges` of `blackcube/webauthn`, on `webauthn-rs-core`: the library draws the
/// challenge with the options, so the options are asked here, and the challenge is kept with its state for
/// `challenge_ttl` seconds under `webauthn_challenge_<purpose>_<sha256 of the challenge>`; the answer takes it back,
/// once.
pub struct PasskeyChallenges<C: ChallengeCache> {
    cache: C,
    webauthn: Webauthn,
}

impl<C: ChallengeCache> PasskeyChallenges<C> {
    pub fn new(cache: C, webauthn: Webauthn) -> PasskeyChallenges<C> {
        PasskeyChallenges { cache, webauthn }
    }

    pub fn webauthn(&self) -> &Webauthn {
        &self.webauthn
    }

    pub fn cache(&self) -> &C {
        &self.cache
    }

    /// The options of an enrolment for this owner, their challenge kept for the answer. `None` when the options
    /// cannot be built or the challenge cannot be kept.
    pub async fn creation_options(
        &self,
        user_id: impl Into<OwnerId>,
        user_handle: &str,
        user_name: &str,
        user_display_name: &str,
        enrolled_credentials: &[EnrolledCredential],
        headers: &HeaderMap,
    ) -> Option<PublicKeyCredentialCreationOptions> {
        let (options, state) =
            self.webauthn
                .creation_options(user_handle, user_name, user_display_name, enrolled_credentials, headers)?;
        let challenge = URL_SAFE_NO_PAD.encode(&options.challenge);
        let pending_challenge = PendingChallenge::new(
            Some(user_id.into()),
            Some(user_handle.to_string()),
            ChallengeState::Registration(state),
        );
        let kept = self
            .store(&challenge, ChallengePurpose::Enrol, &pending_challenge)
            .await;

        (kept == true).then_some(options)
    }

    /// The options of a login, their challenge kept for the answer. `None` when the options cannot be built or the
    /// challenge cannot be kept.
    pub async fn request_options(&self, headers: &HeaderMap) -> Option<PublicKeyCredentialRequestOptions> {
        let (options, state) = self.webauthn.request_options(headers)?;
        let challenge = URL_SAFE_NO_PAD.encode(&options.challenge);
        let pending_challenge = PendingChallenge::new(None, None, ChallengeState::Authentication(state));
        let kept = self
            .store(&challenge, ChallengePurpose::Login, &pending_challenge)
            .await;

        (kept == true).then_some(options)
    }

    /// Keeps a challenge for `challenge_ttl` seconds; `false` when the cache did not write it.
    pub async fn store(
        &self,
        challenge: &str,
        purpose: ChallengePurpose,
        pending_challenge: &PendingChallenge,
    ) -> bool {
        let ttl = Duration::from_secs(self.webauthn.config().challenge_ttl);
        let mut kept = false;

        match serde_json::to_string(pending_challenge) {
            Ok(value) => {
                kept = self.cache.set(&self.cache_key(challenge, purpose), value, ttl).await;
            }
            Err(error) => {
                tracing::error!("WebAuthn challenge not kept: {error}");
            }
        }

        kept
    }

    /// The challenge back from the cache, removed so it serves once; `None` when it is unknown, expired, already
    /// served, issued for the other purpose, or when the cache cannot remove it.
    pub async fn take(&self, challenge: &str, purpose: ChallengePurpose) -> Option<PendingChallenge> {
        let key = self.cache_key(challenge, purpose);
        let value = self.cache.get(&key).await?;
        let removed = self.cache.delete(&key).await;

        serde_json::from_str::<PendingChallenge>(&value)
            .ok()
            .filter(|_| removed == true)
    }

    /// `webauthn_challenge_<purpose>_<sha256 of the challenge>`: a key every cache accepts, whatever the challenge
    /// the browser posts.
    pub fn cache_key(&self, challenge: &str, purpose: ChallengePurpose) -> String {
        format!(
            "{CACHE_KEY_PREFIX}{}_{}",
            purpose.as_str(),
            hex::encode(Sha256::digest(challenge.as_bytes()))
        )
    }
}
