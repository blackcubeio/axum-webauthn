//! The login by passkey: the application implements [`PasskeyLogin`] (its passkeys found and saved, its refusal), the
//! package verifies the answer of the authenticator in the middleware [`passkey_guard`].

use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::HeaderMap;
use axum::middleware::{Next, from_fn_with_state};
use axum::response::Response;
use axum::routing::Route;
use serde_json::Value;
use tower::{Layer, Service};
use webauthn_rs_core::proto::PublicKeyCredential;

use crate::challenges::{ChallengeCache, ChallengePurpose, PasskeyChallenges};
use crate::passkey::Passkey;

/// The largest body the middleware reads: a login answer is a few kilobytes.
pub const LOGIN_BODY_LIMIT: usize = 64 * 1024;

/// WHAT THE APPLICATION TELLS THE LOGIN — the abstract methods of the `AbstractPasskeyMiddleware` of
/// `blackcube/webauthn`.
pub trait PasskeyLogin: Send + Sync + 'static {
    /// The passkey of the application, put on the request (`Extension<Self::Passkey>`) for the handler.
    type Passkey: Passkey;

    /// The passkey of this credential identifier, `None` when there is none — also the place to refuse a blocked
    /// owner.
    fn get_passkey(&self, credential_id: &str) -> impl Future<Output = Option<Self::Passkey>> + Send;

    /// Stores the new signature counter of the passkey; `false` when it was not stored, which refuses the login.
    fn save_counter(&self, passkey: &Self::Passkey, counter: u32) -> impl Future<Output = bool> + Send;

    /// The answer of a refused login, one for every cause (`401`).
    fn refuse(&self) -> Response;
}

/// The login and the challenges, as the middleware holds them.
pub struct PasskeyGuard<L: PasskeyLogin, C: ChallengeCache> {
    login: Arc<L>,
    challenges: Arc<PasskeyChallenges<C>>,
}

impl<L: PasskeyLogin, C: ChallengeCache> Clone for PasskeyGuard<L, C> {
    fn clone(&self) -> PasskeyGuard<L, C> {
        PasskeyGuard {
            login: self.login.clone(),
            challenges: self.challenges.clone(),
        }
    }
}

/// THE LOGIN MIDDLEWARE, on the route that signs in (`route_layer`). The body `{challenge, credential}` is verified:
/// the login challenge taken from the cache (once), the passkey of the application found and active, the answer
/// checked by `webauthn-rs-core` (origin, relying party, user verification, signature, counter), the new counter
/// saved. Then the passkey goes on the request (`Extension<L::Passkey>`) and the body is given back to the handler,
/// which signs its owner in. Anything else is answered by [`PasskeyLogin::refuse`].
pub fn passkey_guard<L, C>(
    login: Arc<L>,
    challenges: Arc<PasskeyChallenges<C>>,
) -> impl Layer<
    Route,
    Service: Service<Request, Response = Response, Error = Infallible, Future: Send + 'static>
                 + Clone
                 + Send
                 + Sync
                 + 'static,
> + Clone
+ Send
+ Sync
+ 'static
where
    L: PasskeyLogin,
    C: ChallengeCache,
{
    from_fn_with_state(PasskeyGuard { login, challenges }, guard::<L, C>)
}

async fn guard<L: PasskeyLogin, C: ChallengeCache>(
    State(passkey_guard): State<PasskeyGuard<L, C>>,
    request: Request,
    next: Next,
) -> Response {
    let (parts, body) = request.into_parts();
    let mut passkey = None;
    let mut body_bytes = None;

    match to_bytes(body, LOGIN_BODY_LIMIT).await {
        Ok(bytes) => {
            passkey = verify_passkey_login(
                passkey_guard.login.as_ref(),
                passkey_guard.challenges.as_ref(),
                &parts.headers,
                &bytes,
            )
            .await;
            body_bytes = Some(bytes);
        }
        Err(error) => {
            tracing::warn!("Passkey login refused: the body cannot be read: {error}");
        }
    }

    match (passkey, body_bytes) {
        (Some(passkey), Some(bytes)) => {
            let mut request = Request::from_parts(parts, Body::from(bytes));
            request.extensions_mut().insert(passkey);
            next.run(request).await
        }
        _ => passkey_guard.login.refuse(),
    }
}

/// The verification of the middleware, for an application that reads the body itself: the passkey of the login, or
/// `None` when it is refused. The challenge is consumed before the passkey is read: a refused login cannot be retried
/// with the same challenge.
pub async fn verify_passkey_login<L: PasskeyLogin, C: ChallengeCache>(
    login: &L,
    challenges: &PasskeyChallenges<C>,
    headers: &HeaderMap,
    body: &[u8],
) -> Option<L::Passkey> {
    let mut verified_passkey = None;
    let (challenge, credential) = login_body_of(body).unzip();

    match (challenge, credential) {
        (Some(challenge), Some(credential)) => match challenges.take(&challenge, ChallengePurpose::Login).await {
            Some(pending_challenge) => match login.get_passkey(&credential.id).await {
                Some(passkey) if passkey.is_active() == true => {
                    let webauthn = challenges.webauthn();
                    let credential_record = webauthn.create_credential_record(
                        passkey.id(),
                        passkey.credential_public_key(),
                        passkey.counter(),
                        &passkey.transport_list(),
                    );
                    let authentication_result = match (pending_challenge.authentication_state(), credential_record) {
                        (Some(state), Some(record)) => {
                            webauthn.verify_authentication(&credential, state, record, headers)
                        }
                        _ => None,
                    };

                    if let Some(result) = authentication_result {
                        if login.save_counter(&passkey, result.counter()).await == true {
                            verified_passkey = Some(passkey);
                        } else {
                            tracing::error!("Passkey login refused: the counter of {} was not saved", credential.id);
                        }
                    }
                }
                _ => {
                    tracing::warn!("Passkey login refused: unknown or inactive passkey {}", credential.id);
                }
            },
            None => {
                tracing::warn!("Passkey login refused: no pending challenge");
            }
        },
        _ => {
            tracing::warn!("Passkey login refused: the body carries no challenge and credential");
        }
    }

    verified_passkey
}

/// The challenge and the credential of a login body, `None` when one is missing or malformed.
fn login_body_of(body: &[u8]) -> Option<(String, PublicKeyCredential)> {
    let mut login_body = serde_json::from_slice::<Value>(body).ok()?;
    let challenge = login_body.get("challenge")?.as_str()?.to_string();
    let credential = serde_json::from_value::<PublicKeyCredential>(login_body.get_mut("credential")?.take()).ok()?;

    Some((challenge, credential))
}
