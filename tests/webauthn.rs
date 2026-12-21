//! THE CONTRACT OF blackcube/webauthn — the tests of its `WebauthnCest`, on the same reference ceremonies: what the
//! reference accepted is accepted, what it refused is refused, and the options carry the same contract. EdDSA is
//! refused: `webauthn-rs-core` does not verify it. No mock.

mod support;

use axum_webauthn::proto::{Credential, PublicKeyCredential, RegisterPublicKeyCredential};
use axum_webauthn::{EnrolledCredential, Webauthn};
use serde_json::{Value, json};
use support::{OTHER_CHALLENGE, REFERENCE, ReferenceCeremony};

/// The key as the reference library stored it: the columns of the JSON contract, in base64url.
fn stored_record(webauthn: &Webauthn, ceremony: &ReferenceCeremony, counter: u32) -> Credential {
    let credential = &ceremony.registration.credential;

    webauthn
        .create_credential_record(&credential.id, &credential.public_key, counter, &credential.transports)
        .expect("the stored key decodes")
}

fn registration_of(response: &Value) -> Option<RegisterPublicKeyCredential> {
    serde_json::from_value(response.clone()).ok()
}

fn authentication_of(response: &Value) -> Option<PublicKeyCredential> {
    serde_json::from_value(response.clone()).ok()
}

#[test]
fn verifies_the_registrations_of_the_reference_the_key_the_reference_stored() {
    let webauthn = support::webauthn();

    for ceremony in support::verified_ceremonies() {
        let registration = &ceremony.registration;
        let state = support::registration_state(ceremony.registration_challenge());
        let credential = registration_of(&registration.response).expect("the reference answer parses");
        let info = webauthn.verify_registration(&credential, &state, &support::headers());
        let info = info.unwrap_or_else(|| panic!("{} is verified", ceremony.algorithm));

        assert_eq!(info.id, registration.credential.id);
        assert_eq!(info.credential_public_key, registration.credential.public_key);
        assert_eq!(info.counter, registration.credential.counter);
        assert_eq!(info.transports, registration.credential.transports);
        assert_eq!(info.aaguid.as_deref(), Some(registration.credential.aaguid.as_str()));
        assert_eq!(info.attestation_type, registration.credential.fmt);
        assert_eq!(info.credential_type, registration.credential.credential_type);
    }
}

#[test]
fn refuses_the_eddsa_registration_webauthn_rs_core_does_not_verify_it() {
    let ceremony = &REFERENCE.eddsa;
    let state = support::registration_state(ceremony.registration_challenge());
    let credential = registration_of(&ceremony.registration.response).expect("the reference answer parses");

    assert_eq!(
        support::webauthn().verify_registration(&credential, &state, &support::headers()),
        None
    );
}

#[test]
fn verifies_the_logins_of_the_reference_with_the_stored_key_the_new_counter() {
    let webauthn = support::webauthn();

    for ceremony in support::verified_ceremonies() {
        let authentication = &ceremony.authentication;
        let state = support::authentication_state(ceremony.authentication_challenge());
        let credential = authentication_of(&authentication.response).expect("the reference answer parses");
        let record = stored_record(&webauthn, ceremony, ceremony.registration.credential.counter);
        let result = webauthn.verify_authentication(&credential, &state, record, &support::headers());

        assert_eq!(result.map(|result| result.counter()), Some(authentication.new_counter));
    }
}

#[test]
fn refuses_the_registrations_the_reference_refused() {
    let webauthn = support::webauthn();
    let other_origin_webauthn = support::webauthn_on(&REFERENCE.rp_id, "https://other.test");
    let other_rp_id_webauthn = support::webauthn_on("other.test", &REFERENCE.origin);

    for ceremony in support::verified_ceremonies() {
        let registration = &ceremony.registration;
        let state = support::registration_state(ceremony.registration_challenge());
        let other_state = support::registration_state(OTHER_CHALLENGE);
        let credential = registration_of(&registration.response).expect("the reference answer parses");
        let refused_cases = [
            (
                "otherChallenge",
                webauthn.verify_registration(&credential, &other_state, &support::headers()),
            ),
            (
                "otherOrigin",
                other_origin_webauthn.verify_registration(&credential, &state, &support::headers()),
            ),
            (
                "otherRpId",
                other_rp_id_webauthn.verify_registration(&credential, &state, &support::headers()),
            ),
        ];

        for (case_name, info) in refused_cases {
            assert!(
                registration.refusals.get(case_name).is_some(),
                "{case_name} is a refusal of the reference"
            );
            assert_eq!(info, None, "{} {case_name} is refused", ceremony.algorithm);
        }
    }
}

#[test]
fn refuses_the_logins_the_reference_refused() {
    let webauthn = support::webauthn();
    let other_origin_webauthn = support::webauthn_on(&REFERENCE.rp_id, "https://other.test");

    for ceremony in support::verified_ceremonies() {
        let authentication = &ceremony.authentication;
        let state = support::authentication_state(ceremony.authentication_challenge());
        let other_state = support::authentication_state(OTHER_CHALLENGE);
        let credential = authentication_of(&authentication.response).expect("the reference answer parses");
        let mut tampered_response = authentication.response.clone();
        let signature = tampered_response["response"]["signature"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        tampered_response["response"]["signature"] = json!(support::alter_last_byte(&signature));
        let tampered_credential = authentication_of(&tampered_response).expect("the altered answer parses");
        let counter = ceremony.registration.credential.counter;
        let refused_cases = [
            (
                "otherChallenge",
                webauthn.verify_authentication(
                    &credential,
                    &other_state,
                    stored_record(&webauthn, ceremony, counter),
                    &support::headers(),
                ),
            ),
            (
                "otherOrigin",
                other_origin_webauthn.verify_authentication(
                    &credential,
                    &state,
                    stored_record(&webauthn, ceremony, counter),
                    &support::headers(),
                ),
            ),
            (
                "alteredSignature",
                webauthn.verify_authentication(
                    &tampered_credential,
                    &state,
                    stored_record(&webauthn, ceremony, counter),
                    &support::headers(),
                ),
            ),
            (
                "counterAlreadySeen",
                webauthn.verify_authentication(
                    &credential,
                    &state,
                    stored_record(&webauthn, ceremony, authentication.new_counter),
                    &support::headers(),
                ),
            ),
        ];

        for (case_name, result) in refused_cases {
            assert!(
                authentication.refusals.get(case_name).is_some(),
                "{case_name} is a refusal of the reference"
            );
            assert!(result.is_none(), "{} {case_name} is refused", ceremony.algorithm);
        }
    }
}

#[test]
fn refuses_the_credential_of_the_other_ceremony() {
    let webauthn = support::webauthn();
    let ceremony = &REFERENCE.es256;
    let registration_state = support::registration_state(ceremony.registration_challenge());
    let authentication_state = support::authentication_state(ceremony.authentication_challenge());
    let record = stored_record(&webauthn, ceremony, ceremony.registration.credential.counter);
    let assertion_as_registration = registration_of(&ceremony.authentication.response)
        .and_then(|credential| webauthn.verify_registration(&credential, &registration_state, &support::headers()));
    let attestation_as_assertion = authentication_of(&ceremony.registration.response).and_then(|credential| {
        webauthn.verify_authentication(&credential, &authentication_state, record, &support::headers())
    });

    assert_eq!(assertion_as_registration, None);
    assert!(attestation_as_assertion.is_none());
}

#[test]
fn answers_creation_options_that_carry_the_contract_of_the_reference() {
    let reference_options = &REFERENCE.es256.registration.options;
    let enrolled_credential = &REFERENCE.rs256.registration.credential;
    let (options, _) = support::webauthn()
        .creation_options(
            reference_options["user"]["id"].as_str().unwrap_or_default(),
            reference_options["user"]["name"].as_str().unwrap_or_default(),
            reference_options["user"]["displayName"].as_str().unwrap_or_default(),
            &[EnrolledCredential {
                id: enrolled_credential.id.clone(),
                transports: enrolled_credential.transports.clone(),
            }],
            &support::headers(),
        )
        .expect("creation options");
    let options = serde_json::to_value(options).expect("the options serialise");

    assert_eq!(options["challenge"].as_str().map(str::len), Some(43));
    assert_ne!(options["challenge"], reference_options["challenge"]);
    assert_eq!(options["rp"]["id"], reference_options["rp"]["id"]);
    assert_eq!(options["rp"]["name"], json!(REFERENCE.rp_id));
    assert_eq!(options["extensions"], reference_options["extensions"]);
    assert_eq!(options["user"], reference_options["user"]);
    assert_eq!(options["timeout"], reference_options["timeout"]);
    assert_eq!(options["attestation"], reference_options["attestation"]);
    assert_eq!(options["authenticatorSelection"]["residentKey"], json!("required"));
    assert_eq!(options["authenticatorSelection"]["userVerification"], json!("required"));
    assert_eq!(options["authenticatorSelection"]["requireResidentKey"], json!(true));
    assert_eq!(
        options["pubKeyCredParams"],
        json!([
            {"type": "public-key", "alg": -7},
            {"type": "public-key", "alg": -257},
        ])
    );
    assert_eq!(
        options["excludeCredentials"],
        json!([
            {"type": "public-key", "id": enrolled_credential.id, "transports": enrolled_credential.transports},
        ])
    );
}

#[test]
fn answers_request_options_that_announce_no_key() {
    let reference_options = &REFERENCE.es256.authentication.options;
    let (options, _) = support::webauthn()
        .request_options(&support::headers())
        .expect("request options");
    let options = serde_json::to_value(options).expect("the options serialise");

    assert_eq!(options["challenge"].as_str().map(str::len), Some(43));
    assert_eq!(options["rpId"], reference_options["rpId"]);
    assert_eq!(options["timeout"], reference_options["timeout"]);
    assert_eq!(options["userVerification"], reference_options["userVerification"]);
    assert_eq!(options["allowCredentials"], json!([]));
}
