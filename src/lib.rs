//! PASSKEYS FOR AXUM — the port of `blackcube/webauthn`, on `webauthn-rs-core`. The package runs the ceremonies and
//! verifies their answers; the application keeps its passkeys, its challenges and its models where it wants, through
//! traits:
//!   - [`ChallengeCache`], the cache the challenges wait in (Redis in the samples);
//!   - [`Passkey`] and [`PasskeyStore`], its passkeys: the routes call [`PasskeyCeremonies`], one method each, or
//!     the middleware [`passkey_guard`] for the login;
//!   - [`PasskeyDevices`], the catalogue of authenticator models refreshed from the registry shipped in the crate.
//!
//! The JSON contract is the one of the other ports: options in, `{challenge, credential}` back, base64url. The
//! options draw the challenge ([`PasskeyChallenges::creation_options`], [`PasskeyChallenges::request_options`]).

mod ceremonies;
mod challenges;
#[cfg(feature = "command")]
mod command;
mod config;
mod devices;
mod guard;
mod passkey;
mod webauthn;

pub use ceremonies::{EnrolmentBody, LoginBody, PasskeyCeremonies, PasskeyStore};
pub use challenges::{
    CACHE_KEY_PREFIX, ChallengeCache, ChallengePurpose, ChallengeState, OwnerId, PasskeyChallenges, PendingChallenge,
};
#[cfg(feature = "command")]
pub use command::RefreshDevicesCommand;
pub use config::{DEFAULT_CHALLENGE_TTL, DEFAULT_TIMEOUT, WebauthnConfig};
pub use devices::{
    PasskeyDevice, PasskeyDevices, PasskeyDevicesRefresh, REGISTRY, RefreshError, RefreshResult, RegistryEntry,
};
pub use guard::{LOGIN_BODY_LIMIT, PasskeyGuard, passkey_guard};
pub use passkey::Passkey;
pub use webauthn::{ALGORITHMS, EnrolledCredential, RegistrationInfo, Webauthn};

/// The types of `webauthn-rs-core` the API speaks: options, answers, states, keys.
pub use webauthn_rs_core::proto;
