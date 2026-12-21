//! THE CHALLENGES of blackcube/webauthn — the tests of its `PasskeyChallengesCest`, in the cache of the samples on the
//! local Redis: each step builds its own `PasskeyChallenges` on a new connection, as two requests would, so a
//! challenge is only found if the store outlives the instance that issued it. No mock.

mod support;

use std::time::Duration;

use axum_webauthn::{ChallengePurpose, OwnerId};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

#[tokio::test]
async fn serves_a_challenge_once_for_its_user() {
    let options = support::passkey_challenges(120)
        .await
        .creation_options(
            42,
            "NDI",
            "reference@webauthn.test",
            "reference",
            &[],
            &support::headers(),
        )
        .await
        .expect("creation options");
    let challenge = URL_SAFE_NO_PAD.encode(&options.challenge);
    let pending_challenge = support::passkey_challenges(120)
        .await
        .take(&challenge, ChallengePurpose::Enrol)
        .await;

    assert_eq!(challenge.len(), 43);
    assert_eq!(
        pending_challenge.as_ref().and_then(|pending| pending.user_id()),
        Some(&OwnerId::Number(42))
    );
    assert!(
        pending_challenge
            .and_then(|pending| pending.registration_state().cloned())
            .is_some()
    );
    assert!(
        support::passkey_challenges(120)
            .await
            .take(&challenge, ChallengePurpose::Enrol)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn issues_a_login_challenge_without_user() {
    let options = support::passkey_challenges(120)
        .await
        .request_options(&support::headers())
        .await
        .expect("request options");
    let challenge = URL_SAFE_NO_PAD.encode(&options.challenge);
    let pending_challenge = support::passkey_challenges(120)
        .await
        .take(&challenge, ChallengePurpose::Login)
        .await
        .expect("the login challenge is pending");

    assert_eq!(pending_challenge.user_id(), None);
    assert!(pending_challenge.authentication_state().is_some());
}

#[tokio::test]
async fn binds_a_challenge_to_its_purpose() {
    let options = support::passkey_challenges(120)
        .await
        .request_options(&support::headers())
        .await
        .expect("request options");
    let challenge = URL_SAFE_NO_PAD.encode(&options.challenge);

    assert!(
        support::passkey_challenges(120)
            .await
            .take(&challenge, ChallengePurpose::Enrol)
            .await
            .is_none()
    );
    assert!(
        support::passkey_challenges(120)
            .await
            .take(&challenge, ChallengePurpose::Login)
            .await
            .is_some()
    );
}

#[tokio::test]
async fn refuses_an_expired_challenge() {
    let options = support::passkey_challenges(1)
        .await
        .request_options(&support::headers())
        .await
        .expect("request options");
    let challenge = URL_SAFE_NO_PAD.encode(&options.challenge);

    tokio::time::sleep(Duration::from_secs(2)).await;

    assert!(
        support::passkey_challenges(1)
            .await
            .take(&challenge, ChallengePurpose::Login)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn refuses_an_unknown_challenge() {
    assert!(
        support::passkey_challenges(120)
            .await
            .take("unknown-challenge", ChallengePurpose::Login)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn draws_the_challenges_at_random() {
    let passkey_challenges = support::passkey_challenges(120).await;
    let first_options = passkey_challenges
        .request_options(&support::headers())
        .await
        .expect("request options");
    let second_options = passkey_challenges
        .request_options(&support::headers())
        .await
        .expect("request options");

    assert_ne!(first_options.challenge, second_options.challenge);
}

#[tokio::test]
async fn keeps_the_challenge_under_the_key_of_blackcube_webauthn() {
    let passkey_challenges = support::passkey_challenges(120).await;
    let options = passkey_challenges
        .request_options(&support::headers())
        .await
        .expect("request options");
    let challenge = URL_SAFE_NO_PAD.encode(&options.challenge);
    let key = passkey_challenges.cache_key(&challenge, ChallengePurpose::Login);
    let mut manager = support::redis_cache().await.manager;
    let ttl: i64 = redis::cmd("TTL")
        .arg(&key)
        .query_async(&mut manager)
        .await
        .expect("the TTL of the key");

    assert!(key.starts_with("webauthn_challenge_login_"));
    assert_eq!(key.len(), "webauthn_challenge_login_".len() + 64);
    assert!(ttl > 0 && ttl <= 120, "ttl {ttl}");
}
