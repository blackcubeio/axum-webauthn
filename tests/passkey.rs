//! THE PASSKEYS of blackcube/webauthn — the tests of its `PasskeyCest`: the sample model on the sample table, the keys
//! of the reference ceremonies stored, read back, used for a login. A real database, no mock.

mod support;

use axum_webauthn::Passkey as _;
use axum_webauthn::proto::PublicKeyCredential;
use axum_webauthn::{OwnerId, PasskeyStore};
use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter};
use support::passkey::{Column as PasskeyColumn, Entity as PasskeyEntity};
use support::passkey_store::SamplePasskeyStore;

#[tokio::test]
async fn stores_the_keys_of_the_reference_and_reads_them_back() {
    let (db, _lock) = support::database().await;

    for ceremony in support::REFERENCE.all.iter() {
        let credential = &ceremony.registration.credential;

        support::store_reference_passkey(&db, ceremony).await;
        let passkey = support::read_passkey(&db, &credential.id)
            .await
            .expect("the key is read back");

        assert_eq!(passkey.user_id, support::OWNER_ID);
        assert_eq!(passkey.owner_id(), OwnerId::Number(support::OWNER_ID));
        assert_eq!(passkey.name(), ceremony.algorithm);
        assert_eq!(passkey.credential_public_key, credential.public_key);
        assert_eq!(
            passkey.user_handle,
            ceremony.registration.options["user"]["id"].as_str().unwrap_or_default()
        );
        assert_eq!(passkey.counter(), credential.counter);
        assert_eq!(passkey.aaguid.as_deref(), Some(credential.aaguid.as_str()));
        assert_eq!(passkey.transports(), credential.transports.join(","));
        assert_eq!(passkey.transport_list(), credential.transports);
        assert!(passkey.is_active());
        assert!(passkey.date_create.and_utc().timestamp() > 0);
    }
}

#[tokio::test]
async fn logs_the_stored_keys_in_and_keeps_their_counter() {
    let (db, _lock) = support::database().await;
    let webauthn = support::webauthn();
    let store = SamplePasskeyStore { db: db.clone() };

    for ceremony in support::verified_ceremonies() {
        let authentication = &ceremony.authentication;

        support::store_reference_passkey(&db, ceremony).await;
        let passkey = support::read_passkey(&db, &ceremony.registration.credential.id)
            .await
            .expect("the stored key");
        let record = webauthn
            .create_credential_record(
                passkey.id(),
                passkey.credential_public_key(),
                passkey.counter(),
                &passkey.transport_list(),
            )
            .expect("the stored key decodes");
        let credential: PublicKeyCredential =
            serde_json::from_value(authentication.response.clone()).expect("the reference answer parses");
        let state = support::authentication_state(ceremony.authentication_challenge());
        let result = webauthn
            .verify_authentication(&credential, &state, record, &support::headers())
            .expect("the stored key logs in");

        let saved = store
            .save_counter(&passkey, result.counter())
            .await
            .expect("the counter is saved");

        assert_eq!(saved.counter(), authentication.new_counter);
        assert_eq!(
            support::read_passkey(&db, passkey.id())
                .await
                .map(|passkey| passkey.counter()),
            Some(authentication.new_counter)
        );
    }
}

#[tokio::test]
async fn lists_the_passkeys_by_owner() {
    let (db, _lock) = support::database().await;

    for ceremony in support::REFERENCE.all.iter() {
        support::store_reference_passkey(&db, ceremony).await;
    }

    let owned = PasskeyEntity::find()
        .filter(PasskeyColumn::UserId.eq(support::OWNER_ID))
        .count(&db)
        .await;
    let not_owned = PasskeyEntity::find()
        .filter(PasskeyColumn::UserId.eq(support::OWNER_ID + 1))
        .count(&db)
        .await;

    let store = SamplePasskeyStore { db };

    assert_eq!(owned.ok(), Some(3));
    assert_eq!(not_owned.ok(), Some(0));
    assert_eq!(store.owner_passkeys(&OwnerId::Number(support::OWNER_ID)).await.len(), 3);
    assert_eq!(
        store
            .owner_passkeys(&OwnerId::Number(support::OWNER_ID + 1))
            .await
            .len(),
        0
    );
    assert_eq!(store.owner_passkeys(&OwnerId::from("42")).await.len(), 0);
}

#[tokio::test]
async fn answers_none_for_an_unknown_passkey() {
    let (db, _lock) = support::database().await;

    assert!(support::read_passkey(&db, "unknown-credential").await.is_none());
    assert!(
        SamplePasskeyStore { db }
            .get_passkey("unknown-credential")
            .await
            .is_none()
    );
}
