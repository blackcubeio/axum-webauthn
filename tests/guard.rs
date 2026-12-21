//! THE PASSKEY LOGIN of blackcube/webauthn — the tests of its `PasskeyMiddlewareCest`, on the sample store behind
//! `passkey_guard`: a reference login reaches the handler with its passkey and its body, anything else is refused. The
//! middleware is run as axum runs it, on a real `Router`; a real database, the cache of the samples on the local
//! Redis, no mock.

mod support;

use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::Extension;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use axum_webauthn::passkey_guard;
use sea_orm::{ActiveModelTrait, ActiveValue, DatabaseConnection, IntoActiveModel};
use serde_json::{Value, json};
use support::ReferenceCeremony;
use support::passkey::Model as Passkey;
use tower::ServiceExt;

/// The route that signs in, behind the middleware: it answers the owner of the passkey and the body it was given.
async fn sign_in(Extension(passkey): Extension<Passkey>, body: String) -> Json<Value> {
    Json(json!({
        "ownerId": passkey.user_id,
        "body": serde_json::from_str::<Value>(&body).unwrap_or(Value::Null),
    }))
}

/// The refusal of the application: one answer for every cause.
fn refuse() -> Response {
    StatusCode::UNAUTHORIZED.into_response()
}

/// The router of the application, and the answer it gives to this body.
async fn post_login(db: &DatabaseConnection, body: Value) -> (StatusCode, Value) {
    let ceremonies = Arc::new(support::passkey_ceremonies(db).await);
    let router = Router::new()
        .route("/auth/passkeys/token", post(sign_in))
        .route_layer(passkey_guard(ceremonies, refuse));
    let request = Request::post("/auth/passkeys/token")
        .header("host", support::REFERENCE.rp_id.as_str())
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("a request");
    let response = router.oneshot(request).await.expect("an answer");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("the body of the answer");

    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn login_body(challenge: &str, credential: &Value) -> Value {
    json!({
        "challenge": challenge,
        "credential": credential,
    })
}

async fn counter_of(db: &DatabaseConnection, ceremony: &ReferenceCeremony) -> Option<i32> {
    support::read_passkey(db, &ceremony.registration.credential.id)
        .await
        .map(|passkey| passkey.counter)
}

#[tokio::test]
async fn lets_a_reference_login_through_with_its_passkey_and_its_body() {
    let (db, _lock) = support::database().await;

    for ceremony in support::verified_ceremonies() {
        let authentication = &ceremony.authentication;
        let body = login_body(ceremony.authentication_challenge(), &authentication.response);

        support::store_reference_passkey(&db, ceremony).await;
        assert!(support::keep_login_challenge(ceremony).await);
        let (status, answer) = post_login(&db, body.clone()).await;

        assert_eq!(status, StatusCode::OK, "{} logs in", ceremony.algorithm);
        assert_eq!(answer["ownerId"], json!(support::OWNER_ID));
        assert_eq!(answer["body"], body);
        assert_eq!(counter_of(&db, ceremony).await, Some(authentication.new_counter as i32));
    }
}

#[tokio::test]
async fn serves_a_challenge_once() {
    let (db, _lock) = support::database().await;
    let ceremony = &support::REFERENCE.es256;
    let body = login_body(ceremony.authentication_challenge(), &ceremony.authentication.response);

    support::store_reference_passkey(&db, ceremony).await;
    assert!(support::keep_login_challenge(ceremony).await);
    assert_eq!(post_login(&db, body.clone()).await.0, StatusCode::OK);
    support::store_reference_passkey(&db, ceremony).await;

    assert_eq!(post_login(&db, body).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        counter_of(&db, ceremony).await,
        Some(ceremony.registration.credential.counter as i32)
    );
}

#[tokio::test]
async fn refuses_a_challenge_that_was_never_issued() {
    let (db, _lock) = support::database().await;
    let ceremony = &support::REFERENCE.es256;

    support::store_reference_passkey(&db, ceremony).await;
    let body = login_body(support::OTHER_CHALLENGE, &ceremony.authentication.response);

    assert_eq!(post_login(&db, body).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn refuses_an_inactive_passkey() {
    let (db, _lock) = support::database().await;
    let ceremony = &support::REFERENCE.es256;
    let mut passkey = support::store_reference_passkey(&db, ceremony)
        .await
        .into_active_model();

    passkey.active = ActiveValue::Set(false);
    passkey.update(&db).await.expect("the passkey is deactivated");
    assert!(support::keep_login_challenge(ceremony).await);
    let body = login_body(ceremony.authentication_challenge(), &ceremony.authentication.response);

    assert_eq!(post_login(&db, body).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn refuses_an_altered_signature() {
    let (db, _lock) = support::database().await;
    let ceremony = &support::REFERENCE.es256;
    let mut tampered_response = ceremony.authentication.response.clone();
    let signature = tampered_response["response"]["signature"]
        .as_str()
        .unwrap_or_default()
        .to_string();

    tampered_response["response"]["signature"] = json!(support::alter_last_byte(&signature));
    support::store_reference_passkey(&db, ceremony).await;
    assert!(support::keep_login_challenge(ceremony).await);
    let body = login_body(ceremony.authentication_challenge(), &tampered_response);

    assert_eq!(post_login(&db, body).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        counter_of(&db, ceremony).await,
        Some(ceremony.registration.credential.counter as i32)
    );
}

#[tokio::test]
async fn refuses_a_body_without_credential() {
    let (db, _lock) = support::database().await;

    assert_eq!(
        post_login(&db, json!({"challenge": support::OTHER_CHALLENGE})).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(post_login(&db, json!("not a login")).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn refuses_an_eddsa_passkey_webauthn_rs_core_does_not_verify_it() {
    let (db, _lock) = support::database().await;
    let ceremony = &support::REFERENCE.eddsa;

    support::store_reference_passkey(&db, ceremony).await;
    assert!(support::keep_login_challenge(ceremony).await);
    let body = login_body(ceremony.authentication_challenge(), &ceremony.authentication.response);

    assert_eq!(post_login(&db, body).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        counter_of(&db, ceremony).await,
        Some(ceremony.registration.credential.counter as i32)
    );
}
