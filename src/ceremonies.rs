//! The routes of the passkeys, written once: the application implements [`PasskeyStore`] on its model, and calls the
//! method of [`PasskeyCeremonies`] that matches each of its routes — the options of an enrolment, the enrolment, the
//! list, the removal, the options of a login, the login. It answers what it wants (status, token, session).

use std::future::Future;

use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};
use webauthn_rs_core::proto::{
    PublicKeyCredential, PublicKeyCredentialCreationOptions, PublicKeyCredentialRequestOptions,
    RegisterPublicKeyCredential,
};

use crate::challenges::{ChallengeCache, ChallengePurpose, OwnerId, PasskeyChallenges};
use crate::passkey::Passkey;
use crate::webauthn::{EnrolledCredential, RegistrationInfo};

/// WHAT THE APPLICATION STORES — its passkeys, on its own table, with its own owner column. The samples implement it
/// on sea-orm (`samples/passkey_store.rs`).
pub trait PasskeyStore: Send + Sync + 'static {
    /// The passkey of the application, its model.
    type Passkey: Passkey;

    /// The passkey of this credential identifier, `None` when there is none — also the place to refuse a blocked
    /// owner.
    fn get_passkey(&self, credential_id: &str) -> impl Future<Output = Option<Self::Passkey>> + Send;

    /// The passkeys of this owner.
    fn owner_passkeys(&self, owner_id: &OwnerId) -> impl Future<Output = Vec<Self::Passkey>> + Send;

    /// Writes the passkey of a verified enrolment: `registration` gives its columns, `user_handle` the identifier the
    /// authenticator keeps. `None` when it was not written, which refuses the enrolment.
    fn create_passkey(
        &self,
        owner_id: &OwnerId,
        name: &str,
        user_handle: &str,
        registration: &RegistrationInfo,
    ) -> impl Future<Output = Option<Self::Passkey>> + Send;

    /// Stores the new signature counter of the passkey: the passkey as it is stored now, `None` when it was not stored,
    /// which refuses the login.
    fn save_counter(&self, passkey: &Self::Passkey, counter: u32)
    -> impl Future<Output = Option<Self::Passkey>> + Send;

    /// Removes the passkey; `false` when it was not removed.
    fn delete_passkey(&self, passkey: &Self::Passkey) -> impl Future<Output = bool> + Send;
}

/// The body of an enrolment, as `@blackcube/aurelia-webauthn` posts it: the challenge of the options, the name of the
/// key, the answer of the authenticator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrolmentBody {
    pub challenge: String,
    #[serde(default)]
    pub name: String,
    pub credential: RegisterPublicKeyCredential,
}

/// The body of a login, as `@blackcube/aurelia-webauthn` posts it: the challenge of the options, the signature of the
/// authenticator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginBody {
    pub challenge: String,
    pub credential: PublicKeyCredential,
}

/// THE CEREMONIES OF THE ROUTES — the store of the application and the challenges. Built once, shared by the handlers
/// (`Arc`); each method is the work of one route.
pub struct PasskeyCeremonies<S: PasskeyStore, C: ChallengeCache> {
    store: S,
    challenges: PasskeyChallenges<C>,
}

impl<S: PasskeyStore, C: ChallengeCache> PasskeyCeremonies<S, C> {
    pub fn new(store: S, challenges: PasskeyChallenges<C>) -> PasskeyCeremonies<S, C> {
        PasskeyCeremonies { store, challenges }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn challenges(&self) -> &PasskeyChallenges<C> {
        &self.challenges
    }

    /// The options of an enrolment for the signed-in user (`POST /account/passkeys/challenge`): the passkeys of the
    /// user go in `excludeCredentials`, the challenge is kept for this owner with `user_handle`. `None` when they cannot
    /// be issued.
    pub async fn enrol_options(
        &self,
        owner_id: impl Into<OwnerId>,
        user_handle: &str,
        user_name: &str,
        user_display_name: &str,
        headers: &HeaderMap,
    ) -> Option<PublicKeyCredentialCreationOptions> {
        let owner_id = owner_id.into();
        let enrolled_credentials = self
            .store
            .owner_passkeys(&owner_id)
            .await
            .iter()
            .map(EnrolledCredential::from)
            .collect::<Vec<EnrolledCredential>>();

        self.challenges
            .creation_options(
                owner_id,
                user_handle,
                user_name,
                user_display_name,
                &enrolled_credentials,
                headers,
            )
            .await
    }

    /// The enrolment of the signed-in user (`POST /account/passkeys`): the enrolment challenge taken from the cache
    /// (once), issued for this owner, the answer verified, the passkey written by the store. The new passkey, or
    /// `None` when it is refused.
    pub async fn enrol(
        &self,
        owner_id: impl Into<OwnerId>,
        body: &EnrolmentBody,
        headers: &HeaderMap,
    ) -> Option<S::Passkey> {
        let owner_id = owner_id.into();
        let mut passkey = None;

        match self.challenges.take(&body.challenge, ChallengePurpose::Enrol).await {
            Some(pending_challenge) if pending_challenge.user_id() == Some(&owner_id) => {
                let registration = pending_challenge.registration_state().and_then(|state| {
                    self.challenges
                        .webauthn()
                        .verify_registration(&body.credential, state, headers)
                });
                if let (Some(registration), Some(user_handle)) = (registration, pending_challenge.user_handle()) {
                    passkey = self
                        .store
                        .create_passkey(&owner_id, &body.name, user_handle, &registration)
                        .await;
                    if passkey.is_none() == true {
                        tracing::error!(
                            "Passkey enrolment refused: the passkey {} was not stored",
                            registration.id
                        );
                    }
                }
            }
            Some(_) => {
                tracing::warn!("Passkey enrolment refused: the challenge was issued for another owner");
            }
            None => {
                tracing::warn!("Passkey enrolment refused: no pending challenge");
            }
        }

        passkey
    }

    /// The passkeys of the signed-in user (`GET /account/passkeys`).
    pub async fn passkeys(&self, owner_id: impl Into<OwnerId>) -> Vec<S::Passkey> {
        self.store.owner_passkeys(&owner_id.into()).await
    }

    /// The removal of a passkey of the signed-in user (`DELETE /account/passkeys/{id}`): the identifier is not a
    /// secret, so the passkey is removed only when its owner is this user. `false` when it was not removed.
    pub async fn remove(&self, owner_id: impl Into<OwnerId>, credential_id: &str) -> bool {
        let owner_id = owner_id.into();
        let mut removed = false;

        match self.store.get_passkey(credential_id).await {
            Some(passkey) if passkey.owner_id() == owner_id => {
                removed = self.store.delete_passkey(&passkey).await;
            }
            _ => {
                tracing::warn!("Passkey removal refused: {credential_id} is not a passkey of this owner");
            }
        }

        removed
    }

    /// The options of a login (`POST /auth/passkeys/challenge`): discoverable keys, the challenge kept without owner.
    pub async fn login_options(&self, headers: &HeaderMap) -> Option<PublicKeyCredentialRequestOptions> {
        self.challenges.request_options(headers).await
    }

    /// The login (`POST /auth/passkeys/token`): the login challenge taken from the cache (once), the passkey of the
    /// store found and active, the answer checked by `webauthn-rs-core` (origin, relying party, user verification,
    /// signature, counter), the new counter saved. The passkey as stored now, whose owner the application signs in, or
    /// `None` when it is refused. The challenge is consumed before the passkey is read: a refused login cannot be retried with the
    /// same challenge.
    pub async fn verify(&self, body: &LoginBody, headers: &HeaderMap) -> Option<S::Passkey> {
        let mut verified_passkey = None;
        let credential = &body.credential;

        match self.challenges.take(&body.challenge, ChallengePurpose::Login).await {
            Some(pending_challenge) => match self.store.get_passkey(&credential.id).await {
                Some(passkey) if passkey.is_active() == true => {
                    let webauthn = self.challenges.webauthn();
                    let credential_record = webauthn.create_credential_record(
                        passkey.id(),
                        passkey.credential_public_key(),
                        passkey.counter(),
                        &passkey.transport_list(),
                    );
                    let authentication_result = match (pending_challenge.authentication_state(), credential_record) {
                        (Some(state), Some(record)) => {
                            webauthn.verify_authentication(credential, state, record, headers)
                        }
                        _ => None,
                    };

                    if let Some(result) = authentication_result {
                        verified_passkey = self.store.save_counter(&passkey, result.counter()).await;
                        if verified_passkey.is_none() == true {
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
        }

        verified_passkey
    }
}
