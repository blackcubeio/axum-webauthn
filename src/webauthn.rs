//! The ceremonies of WebAuthn on `webauthn-rs-core`: the options of an enrolment and of a login, the verification of
//! their answers, the key stored for a passkey.

use std::collections::BTreeMap;
use std::time::Duration;

use axum::http::HeaderMap;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_cbor_2::Value as CborValue;
use url::Url;
use webauthn_rs_core::WebauthnCore;
use webauthn_rs_core::proto::{
    AttestationConveyancePreference, AttestationFormat, AuthenticationResult, AuthenticationState,
    AuthenticatorTransport, COSEAlgorithm, COSEKey, Credential, ParsedAttestation, PublicKeyCredential,
    PublicKeyCredentialCreationOptions, PublicKeyCredentialRequestOptions, RegisterPublicKeyCredential,
    RegisteredExtensions, RegistrationState, RequestRegistrationExtensions, UserVerificationPolicy,
};

use crate::config::WebauthnConfig;
use crate::passkey::Passkey;

/// The algorithms offered and verified, in this order: ES256, RS256. EdDSA, the first of the other ports, is left out:
/// `webauthn-rs-core` does not verify its signatures (`crypto.rs`, `SshPublicKeyEDUnsupported`).
pub const ALGORITHMS: [COSEAlgorithm; 2] = [COSEAlgorithm::ES256, COSEAlgorithm::RS256];

/// The AAGUID of an authenticator that does not tell its model.
const EMPTY_AAGUID: &str = "00000000-0000-0000-0000-000000000000";

/// The flags of the authenticator data: backup eligible, backed up.
const FLAG_BACKUP_ELIGIBLE: u8 = 0x08;
const FLAG_BACKUP_STATE: u8 = 0x10;

/// A passkey the user already has: announced in `excludeCredentials`, so the authenticator does not enrol it twice.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EnrolledCredential {
    /// The credential identifier, base64url.
    pub id: String,
    /// Its transports (`internal`, `hybrid`, `usb`…), empty when unknown.
    pub transports: Vec<String>,
}

impl<P: Passkey> From<&P> for EnrolledCredential {
    fn from(passkey: &P) -> EnrolledCredential {
        EnrolledCredential {
            id: passkey.id().to_string(),
            transports: passkey.transport_list(),
        }
    }
}

/// The passkey a verified enrolment gives, as the columns store it — what `blackcube/webauthn` stores for the same
/// answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationInfo {
    /// The credential identifier, base64url.
    pub id: String,
    /// The public key as the authenticator gave it (COSE), base64url.
    pub credential_public_key: String,
    /// The signature counter of the authenticator.
    pub counter: u32,
    /// The transports the browser reported.
    pub transports: Vec<String>,
    /// `public-key`.
    pub credential_type: String,
    /// The attestation format (`none`, `packed`…).
    pub attestation_type: String,
    /// The model of the authenticator, `None` when it does not tell it.
    pub aaguid: Option<String>,
}

/// The ceremonies — the `Webauthn` of `blackcube/webauthn`. Built once, shared by the handlers and the middleware.
#[derive(Debug, Clone, Default)]
pub struct Webauthn {
    config: WebauthnConfig,
}

impl Webauthn {
    pub fn new(config: WebauthnConfig) -> Webauthn {
        Webauthn { config }
    }

    pub fn config(&self) -> &WebauthnConfig {
        &self.config
    }

    /// The options of an enrolment, and the state `webauthn-rs-core` needs to verify its answer — the challenge is
    /// drawn here, by the library. `user_handle` is base64url (an internal identifier, no personal data);
    /// `enrolled_credentials` are announced in `excludeCredentials`. `None` when the library refuses the request.
    pub fn creation_options(
        &self,
        user_handle: &str,
        user_name: &str,
        user_display_name: &str,
        enrolled_credentials: &[EnrolledCredential],
        headers: &HeaderMap,
    ) -> Option<(PublicKeyCredentialCreationOptions, RegistrationState)> {
        let user_id = URL_SAFE_NO_PAD.decode(user_handle).ok()?;
        let excluded_ids = enrolled_credentials
            .iter()
            .filter_map(|credential| URL_SAFE_NO_PAD.decode(&credential.id).ok())
            .collect::<Vec<Vec<u8>>>();
        let core = self.core(headers)?;
        let builder = core
            .new_challenge_register_builder(&user_id, user_name, user_display_name)
            .ok()?
            .attestation(AttestationConveyancePreference::None)
            .user_verification_policy(UserVerificationPolicy::Required)
            .credential_algorithms(ALGORITHMS.to_vec())
            .require_resident_key(true)
            .exclude_credentials(Some(excluded_ids))
            .extensions(Some(RequestRegistrationExtensions {
                cred_protect: None,
                uvm: None,
                cred_props: Some(true),
                min_pin_length: None,
                hmac_create_secret: None,
            }));

        core.generate_challenge_register(builder).ok().map(|(response, state)| {
            let mut options = response.public_key;

            if let Some(descriptors) = options.exclude_credentials.as_mut() {
                for (descriptor, credential) in descriptors.iter_mut().zip(enrolled_credentials) {
                    descriptor.transports = Some(Self::transports_of(&credential.transports));
                }
            }

            (options, state)
        })
    }

    /// The options of a login, and the state to verify its answer: no key announced (`allowCredentials` empty), the
    /// authenticator offers the passkeys it holds for the relying party.
    pub fn request_options(
        &self,
        headers: &HeaderMap,
    ) -> Option<(PublicKeyCredentialRequestOptions, AuthenticationState)> {
        let core = self.core(headers)?;
        let builder = core
            .new_challenge_authenticate_builder(Vec::new(), Some(UserVerificationPolicy::Required))
            .ok()?;

        core.generate_challenge_authenticate(builder)
            .ok()
            .map(|(response, state)| (response.public_key, state))
    }

    /// The answer of an enrolment checked against its state (challenge, origin, relying party, user verification,
    /// algorithm): the passkey to store, `None` when it is refused.
    pub fn verify_registration(
        &self,
        credential: &RegisterPublicKeyCredential,
        state: &RegistrationState,
        headers: &HeaderMap,
    ) -> Option<RegistrationInfo> {
        let mut registration_info = None;

        match self.core(headers) {
            Some(core) => match core.register_credential(credential, state, None) {
                Ok(registered) => {
                    registration_info = Self::registration_info_of(credential, registered.counter);
                }
                Err(error) => {
                    tracing::warn!("WebAuthn registration refused: {error:?}");
                }
            },
            None => {
                tracing::warn!("WebAuthn registration refused: the origin is not a URL");
            }
        }

        registration_info
    }

    /// The answer of a login checked against its state and the stored key (challenge, origin, relying party, user
    /// verification, signature, counter): the result with the new counter, `None` when it is refused.
    pub fn verify_authentication(
        &self,
        credential: &PublicKeyCredential,
        state: &AuthenticationState,
        credential_record: Credential,
        headers: &HeaderMap,
    ) -> Option<AuthenticationResult> {
        let mut authentication_result = None;
        let mut allowed_state = state.clone();

        allowed_state.set_allowed_credentials(vec![Self::with_backup_flags(credential_record, credential)]);

        match self.core(headers) {
            Some(core) => match core.authenticate_credential(credential, &allowed_state) {
                Ok(result) => {
                    authentication_result = Some(result);
                }
                Err(error) => {
                    tracing::warn!("WebAuthn login refused: {error:?}");
                }
            },
            None => {
                tracing::warn!("WebAuthn login refused: the origin is not a URL");
            }
        }

        authentication_result
    }

    /// The key a login is verified with, from the stored columns: identifier and public key in base64url, counter,
    /// transports. `None` when a column does not decode.
    pub fn create_credential_record(
        &self,
        credential_id: &str,
        credential_public_key: &str,
        counter: u32,
        transports: &[String],
    ) -> Option<Credential> {
        let cred_id = URL_SAFE_NO_PAD.decode(credential_id).ok()?;
        let public_key_bytes = URL_SAFE_NO_PAD.decode(credential_public_key).ok()?;
        let public_key_value = serde_cbor_2::from_slice::<CborValue>(&public_key_bytes).ok()?;
        let cred = COSEKey::try_from(&public_key_value).ok()?;

        Some(Credential {
            cred_id,
            cred,
            counter,
            transports: Some(Self::transports_of(transports)),
            user_verified: true,
            backup_eligible: false,
            backup_state: false,
            registration_policy: UserVerificationPolicy::Required,
            extensions: RegisteredExtensions::none(),
            attestation: ParsedAttestation::default(),
            attestation_format: AttestationFormat::None,
        })
    }

    /// The engine of `webauthn-rs-core` for this request: its relying party and its origin. The relying party name
    /// is its identifier, as in the other ports.
    pub fn core(&self, headers: &HeaderMap) -> Option<WebauthnCore> {
        let rp_id = self.config.rp_id(headers);
        let origin = Url::parse(&self.config.origin(headers)).ok()?;

        Some(WebauthnCore::new_unsafe_experts_only(
            &rp_id,
            &rp_id,
            vec![origin],
            Duration::from_millis(self.config.timeout),
            None,
            None,
        ))
    }

    /// The columns of a verified enrolment, read in its attestation object: the format, the AAGUID and the public
    /// key as the authenticator wrote them — `webauthn-rs-core` keeps neither the AAGUID of an attestation `none` nor
    /// the bytes of the key.
    fn registration_info_of(credential: &RegisterPublicKeyCredential, counter: u32) -> Option<RegistrationInfo> {
        let attestation = match serde_cbor_2::from_slice::<CborValue>(&credential.response.attestation_object).ok()? {
            CborValue::Map(entries) => entries,
            _ => BTreeMap::new(),
        };
        let attestation_type = match attestation.get(&CborValue::Text("fmt".to_string())) {
            Some(CborValue::Text(format)) => Some(format.clone()),
            _ => None,
        }?;
        let auth_data = match attestation.get(&CborValue::Text("authData".to_string())) {
            Some(CborValue::Bytes(bytes)) => Some(bytes.clone()),
            _ => None,
        }?;
        let aaguid = Self::aaguid_of(auth_data.get(37..53)?);
        let credential_id_length = u16::from_be_bytes([*auth_data.get(53)?, *auth_data.get(54)?]) as usize;
        let public_key_start = 55 + credential_id_length;
        let public_key_bytes = auth_data.get(public_key_start..)?;
        let mut deserializer = serde_cbor_2::Deserializer::from_slice(public_key_bytes);
        <CborValue as Deserialize>::deserialize(&mut deserializer).ok()?;
        let public_key = public_key_bytes.get(..deserializer.byte_offset())?;

        Some(RegistrationInfo {
            id: URL_SAFE_NO_PAD.encode(&credential.raw_id),
            credential_public_key: URL_SAFE_NO_PAD.encode(public_key),
            counter,
            transports: credential
                .response
                .transports
                .as_ref()
                .map(|transports| transports.iter().map(ToString::to_string).collect())
                .unwrap_or_default(),
            credential_type: credential.type_.clone(),
            attestation_type,
            aaguid: Some(aaguid).filter(|aaguid| aaguid != EMPTY_AAGUID),
        })
    }

    /// The stored key with the backup flags the answer carries. The passkeys table does not keep them (nor does the
    /// one of the other ports, whose libraries do not compare them): `webauthn-rs-core` would refuse a synchronised
    /// passkey without them.
    fn with_backup_flags(mut credential_record: Credential, credential: &PublicKeyCredential) -> Credential {
        let flags = credential.response.authenticator_data.get(32).copied().unwrap_or(0);

        credential_record.backup_eligible = flags & FLAG_BACKUP_ELIGIBLE == FLAG_BACKUP_ELIGIBLE;
        credential_record.backup_state = flags & FLAG_BACKUP_STATE == FLAG_BACKUP_STATE;

        credential_record
    }

    /// The AAGUID as text, `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.
    fn aaguid_of(bytes: &[u8]) -> String {
        let text = hex::encode(bytes);

        format!(
            "{}-{}-{}-{}-{}",
            &text[0..8],
            &text[8..12],
            &text[12..16],
            &text[16..20],
            &text[20..32]
        )
    }

    /// The transports `webauthn-rs-core` knows, the others left out.
    fn transports_of(transports: &[String]) -> Vec<AuthenticatorTransport> {
        transports
            .iter()
            .filter_map(|transport| transport.parse::<AuthenticatorTransport>().ok())
            .collect()
    }
}
