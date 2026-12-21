//! THE CEREMONIES OF THE ROUTES — `PasskeyCeremonies` on the sample store: the options of an enrolment, the enrolment
//! of the reference registrations, the list and the removal by owner, the options of a login, the login. A real
//! database, the cache of the samples on the local Redis, no mock.

mod support;

use axum_webauthn::{ChallengePurpose, EnrolmentBody, LoginBody, OwnerId, Passkey as _};
use serde_json::{Value, json};
use support::ReferenceCeremony;

fn enrolment_body(challenge: &str, ceremony: &ReferenceCeremony) -> EnrolmentBody {
    serde_json::from_value(json!({
        "challenge": challenge,
        "name": ceremony.algorithm,
        "credential": ceremony.registration.response,
    }))
    .expect("the reference registration parses")
}

fn login_body(challenge: &str, ceremony: &ReferenceCeremony) -> LoginBody {
    serde_json::from_value(json!({
        "challenge": challenge,
        "credential": ceremony.authentication.response,
    }))
    .expect("the reference login parses")
}

fn user_handle_of(ceremony: &ReferenceCeremony) -> &str {
    ceremony.registration.options["user"]["id"].as_str().unwrap_or_default()
}

#[tokio::test]
async fn gives_the_enrolment_options_with_the_passkeys_of_the_owner_and_keeps_the_challenge_for_the_owner() {
    let (db, _lock) = support::database().await;
    let ceremonies = support::passkey_ceremonies(&db).await;

    for ceremony in support::verified_ceremonies() {
        support::store_reference_passkey(&db, ceremony).await;
    }
    let options = ceremonies
        .enrol_options(
            support::OWNER_ID,
            "NDI",
            "reference@webauthn.test",
            "reference",
            &support::headers(),
        )
        .await
        .expect("enrolment options");
    let options = serde_json::to_value(options).expect("the options serialise");
    let excluded: Vec<Value> = options["excludeCredentials"].as_array().cloned().unwrap_or_default();
    let challenge = options["challenge"].as_str().unwrap_or_default();
    let pending_challenge = ceremonies
        .challenges()
        .take(challenge, ChallengePurpose::Enrol)
        .await
        .expect("the challenge is kept");

    assert_eq!(excluded.len(), 2);
    for ceremony in support::verified_ceremonies() {
        let credential = &ceremony.registration.credential;
        assert!(
            excluded
                .iter()
                .any(|item| item["id"] == json!(credential.id) && item["transports"] == json!(credential.transports))
        );
    }
    assert_eq!(pending_challenge.user_id(), Some(&OwnerId::Number(support::OWNER_ID)));
    assert_eq!(pending_challenge.user_handle(), Some("NDI"));
    assert!(pending_challenge.registration_state().is_some());

    let other_options = ceremonies
        .enrol_options(support::OWNER_ID + 1, "NDM", "other", "other", &support::headers())
        .await
        .map(|options| serde_json::to_value(options).expect("the options serialise"))
        .expect("enrolment options");
    assert_eq!(other_options["excludeCredentials"], json!([]));
}

#[tokio::test]
async fn enrols_the_reference_registrations_for_their_owner() {
    let (db, _lock) = support::database().await;
    let ceremonies = support::passkey_ceremonies(&db).await;

    for ceremony in support::verified_ceremonies() {
        let credential = &ceremony.registration.credential;

        assert!(support::keep_enrol_challenge(ceremony, OwnerId::Number(support::OWNER_ID)).await);
        let body = enrolment_body(ceremony.registration_challenge(), ceremony);
        let passkey = ceremonies
            .enrol(support::OWNER_ID, &body, &support::headers())
            .await
            .expect("the reference registration enrols");
        let stored = support::read_passkey(&db, &credential.id)
            .await
            .expect("the passkey is stored");

        assert_eq!(passkey, stored, "{} is the stored row", ceremony.algorithm);
        assert_eq!(stored.user_id, support::OWNER_ID);
        assert_eq!(stored.name, ceremony.algorithm);
        assert_eq!(stored.credential_type, credential.credential_type);
        assert_eq!(stored.attestation_type, credential.fmt);
        assert_eq!(stored.aaguid.as_deref(), Some(credential.aaguid.as_str()));
        assert_eq!(stored.credential_public_key, credential.public_key);
        assert_eq!(stored.user_handle, user_handle_of(ceremony));
        assert_eq!(stored.counter(), credential.counter);
        assert_eq!(stored.transport_list(), credential.transports);
        assert!(stored.is_active());
    }
}

#[tokio::test]
async fn refuses_an_enrolment_for_another_owner_and_serves_its_challenge_once() {
    let (db, _lock) = support::database().await;
    let ceremonies = support::passkey_ceremonies(&db).await;
    let ceremony = &support::REFERENCE.es256;
    let body = enrolment_body(ceremony.registration_challenge(), ceremony);

    assert!(support::keep_enrol_challenge(ceremony, OwnerId::Number(support::OWNER_ID)).await);
    assert!(
        ceremonies
            .enrol(support::OWNER_ID + 1, &body, &support::headers())
            .await
            .is_none()
    );
    assert!(
        ceremonies
            .enrol(support::OWNER_ID, &body, &support::headers())
            .await
            .is_none()
    );
    assert!(
        support::read_passkey(&db, &ceremony.registration.credential.id)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn refuses_an_enrolment_whose_challenge_was_never_issued() {
    let (db, _lock) = support::database().await;
    let ceremonies = support::passkey_ceremonies(&db).await;
    let ceremony = &support::REFERENCE.es256;
    let body = enrolment_body(support::OTHER_CHALLENGE, ceremony);

    assert!(
        ceremonies
            .enrol(support::OWNER_ID, &body, &support::headers())
            .await
            .is_none()
    );
}

#[tokio::test]
async fn refuses_an_eddsa_enrolment_webauthn_rs_core_does_not_verify_it() {
    let (db, _lock) = support::database().await;
    let ceremonies = support::passkey_ceremonies(&db).await;
    let ceremony = &support::REFERENCE.eddsa;

    assert!(support::keep_enrol_challenge(ceremony, OwnerId::Number(support::OWNER_ID)).await);
    let body = enrolment_body(ceremony.registration_challenge(), ceremony);

    assert!(
        ceremonies
            .enrol(support::OWNER_ID, &body, &support::headers())
            .await
            .is_none()
    );
    assert!(
        support::read_passkey(&db, &ceremony.registration.credential.id)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn lists_and_removes_only_the_passkeys_of_the_owner() {
    let (db, _lock) = support::database().await;
    let ceremonies = support::passkey_ceremonies(&db).await;
    let credential_id = &support::REFERENCE.es256.registration.credential.id;

    for ceremony in support::REFERENCE.all.iter() {
        support::store_reference_passkey(&db, ceremony).await;
    }

    assert_eq!(ceremonies.passkeys(support::OWNER_ID).await.len(), 3);
    assert_eq!(ceremonies.passkeys(support::OWNER_ID + 1).await.len(), 0);
    assert!(ceremonies.remove(support::OWNER_ID + 1, credential_id).await == false);
    assert!(support::read_passkey(&db, credential_id).await.is_some());
    assert!(ceremonies.remove(support::OWNER_ID, credential_id).await);
    assert!(support::read_passkey(&db, credential_id).await.is_none());
    assert!(ceremonies.remove(support::OWNER_ID, credential_id).await == false);
    assert_eq!(ceremonies.passkeys(support::OWNER_ID).await.len(), 2);
}

#[tokio::test]
async fn gives_the_login_options_and_keeps_their_challenge() {
    let (db, _lock) = support::database().await;
    let ceremonies = support::passkey_ceremonies(&db).await;
    let options = ceremonies
        .login_options(&support::headers())
        .await
        .map(|options| serde_json::to_value(options).expect("the options serialise"))
        .expect("login options");
    let challenge = options["challenge"].as_str().unwrap_or_default();
    let pending_challenge = ceremonies
        .challenges()
        .take(challenge, ChallengePurpose::Login)
        .await
        .expect("the challenge is kept");

    assert_eq!(options["allowCredentials"], json!([]));
    assert_eq!(pending_challenge.user_id(), None);
    assert!(pending_challenge.authentication_state().is_some());
}

#[tokio::test]
async fn verifies_the_reference_logins_saves_their_counter_and_serves_their_challenge_once() {
    let (db, _lock) = support::database().await;
    let ceremonies = support::passkey_ceremonies(&db).await;

    for ceremony in support::verified_ceremonies() {
        let body = login_body(ceremony.authentication_challenge(), ceremony);

        support::store_reference_passkey(&db, ceremony).await;
        assert!(support::keep_login_challenge(ceremony).await);
        let passkey = ceremonies
            .verify(&body, &support::headers())
            .await
            .expect("the reference login is verified");

        assert_eq!(passkey.owner_id(), OwnerId::Number(support::OWNER_ID));
        assert_eq!(passkey.counter(), ceremony.authentication.new_counter);
        assert_eq!(
            support::read_passkey(&db, passkey.id())
                .await
                .map(|passkey| passkey.counter()),
            Some(ceremony.authentication.new_counter)
        );
        assert!(ceremonies.verify(&body, &support::headers()).await.is_none());
    }
}
