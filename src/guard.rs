//! The login by passkey as a middleware: [`passkey_guard`] runs [`PasskeyCeremonies::verify`] on the route that signs
//! in, for an application that prefers a layer to a call in its handler.

use std::convert::Infallible;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::Response;
use axum::routing::Route;
use tower::{Layer, Service};

use crate::ceremonies::{LoginBody, PasskeyCeremonies, PasskeyStore};
use crate::challenges::ChallengeCache;

/// The largest body the middleware reads: a login answer is a few kilobytes.
pub const LOGIN_BODY_LIMIT: usize = 64 * 1024;

/// The ceremonies and the refusal, as the middleware holds them.
pub struct PasskeyGuard<S: PasskeyStore, C: ChallengeCache> {
    ceremonies: Arc<PasskeyCeremonies<S, C>>,
    refuse: fn() -> Response,
}

impl<S: PasskeyStore, C: ChallengeCache> Clone for PasskeyGuard<S, C> {
    fn clone(&self) -> PasskeyGuard<S, C> {
        PasskeyGuard {
            ceremonies: self.ceremonies.clone(),
            refuse: self.refuse,
        }
    }
}

/// THE LOGIN MIDDLEWARE, on the route that signs in (`route_layer`) — the `AbstractPasskeyMiddleware` of
/// `blackcube/webauthn`. The body `{challenge, credential}` goes through [`PasskeyCeremonies::verify`]; a verified
/// passkey goes on the request (`Extension<S::Passkey>`) and the body is given back to the handler, which signs its
/// owner in. Anything else is answered by `refuse`, one answer for every cause (`401`).
pub fn passkey_guard<S, C>(
    ceremonies: Arc<PasskeyCeremonies<S, C>>,
    refuse: fn() -> Response,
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
    S: PasskeyStore,
    C: ChallengeCache,
{
    from_fn_with_state(PasskeyGuard { ceremonies, refuse }, guard::<S, C>)
}

async fn guard<S: PasskeyStore, C: ChallengeCache>(
    State(passkey_guard): State<PasskeyGuard<S, C>>,
    request: Request,
    next: Next,
) -> Response {
    let (parts, body) = request.into_parts();
    let mut passkey = None;
    let mut body_bytes = None;

    match to_bytes(body, LOGIN_BODY_LIMIT).await {
        Ok(bytes) => {
            match serde_json::from_slice::<LoginBody>(&bytes) {
                Ok(login_body) => {
                    passkey = passkey_guard.ceremonies.verify(&login_body, &parts.headers).await;
                }
                Err(error) => {
                    tracing::warn!("Passkey login refused: the body carries no challenge and credential: {error}");
                }
            }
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
        _ => (passkey_guard.refuse)(),
    }
}
