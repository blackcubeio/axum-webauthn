# axum-webauthn — Ceremonies

## PasskeyCeremonies

`struct PasskeyCeremonies<S: PasskeyStore, C: ChallengeCache>` (`src/ceremonies.rs:70-73`): the code of the passkey routes. The application gives its store and the challenges, and each of its handlers calls one method, then answers what it wants.

`PasskeyCeremonies::new(store: S, challenges: PasskeyChallenges<C>)` (`:76-78`); `store()`, `challenges()` (`:80-86`). Built once, shared by the handlers and `passkey_guard` in an `Arc`. `owner_id: impl Into<OwnerId>`: `i64`, `String`, `&str`.

| Method | Return | Lines |
|---|---|---|
| `enrol_options(owner_id, user_handle: &str, user_name: &str, user_display_name: &str, headers: &HeaderMap)` | `Option<PublicKeyCredentialCreationOptions>` | `:90-117` |
| `enrol(owner_id, body: &EnrolmentBody, headers: &HeaderMap)` | `Option<S::Passkey>` | `:122-160` |
| `passkeys(owner_id)` | `Vec<S::Passkey>` | `:163-165` |
| `remove(owner_id, credential_id: &str)` | `bool` | `:169-183` |
| `login_options(headers: &HeaderMap)` | `Option<PublicKeyCredentialRequestOptions>` | `:186-188` |
| `verify(body: &LoginBody, headers: &HeaderMap)` | `Option<S::Passkey>` | `:195-233` |

Bodies, `Serialize` + `Deserialize`, read by the application (`Json<EnrolmentBody>`, `Json<LoginBody>`; axum refuses another shape before the handler): `EnrolmentBody { challenge: String, name: String (#[serde(default)]), credential: RegisterPublicKeyCredential }` (`:53-58`), `LoginBody { challenge: String, credential: PublicKeyCredential }` (`:63-66`).

### enrol_options()

`store.owner_passkeys(&owner_id)` → `EnrolledCredential::from` each (`id`, `transport_list()`, `src/webauthn.rs:44-51`); `challenges.creation_options(owner_id, user_handle, user_name, user_display_name, &enrolled, headers)`: the challenge kept with the owner and the user handle (`:99-116`).

### enrol()

| Step | Refusal log |
|---|---|
| `challenges.take(challenge, Enrol)` (`:131`) | warn `Passkey enrolment refused: no pending challenge` (`:155`) |
| `user_id() == Some(&owner_id)` (`:132`) | warn `Passkey enrolment refused: the challenge was issued for another owner` (`:152`) |
| `webauthn().verify_registration(credential, registration_state, headers)` (`:133-137`) | logged by `Webauthn` |
| a verified registration and `user_handle()` of the challenge (`:138`) → `store.create_passkey(&owner_id, &body.name, user_handle, &registration)` (`:139-142`); `None` | error `Passkey enrolment refused: the passkey <id> was not stored` (`:144-147`) |

Stored by the sample store (measured on the ES256 and RS256 reference ceremonies, `tests/ceremonies.rs`): owner, `name` of the body, `id`, `credentialPublicKey`, `counter`, `transports` joined by `,`, `type`, `attestationType`, `aaguid` of `RegistrationInfo`, `userHandle` of the pending challenge, `active` true; the passkey answered equals the stored row.

### remove()

`store.get_passkey(credential_id)`; `None` or `owner_id() != owner_id` → warn `Passkey removal refused: <id> is not a passkey of this owner` (`:178`), `false`; else `store.delete_passkey()`. `OwnerId` compared as it is: `Number(42)` is not `Text("42")`.

### verify()

| Step | Refusal log |
|---|---|
| `challenges.take(challenge, Login)` (`:199`) | warn `Passkey login refused: no pending challenge` (`:228`) |
| `store.get_passkey(credential.id)`, `is_active() == true` (`:200-201`) | warn `Passkey login refused: unknown or inactive passkey <id>` (`:224`) |
| `create_credential_record()` from the columns (`transport_list()`), `verify_authentication(credential, authentication_state, record, headers)` (`:202-214`) | logged by `Webauthn` (`WebAuthn login refused: …`) |
| `store.save_counter(passkey, result.counter())` (`:217`); `None` | error `Passkey login refused: the counter of <id> was not saved` (`:219`) |

Answers the passkey as the store answers it after `save_counter()`, its new counter. The challenge is consumed before the passkey is read: a refused login cannot be retried with the same challenge.

## PasskeyStore

`trait PasskeyStore: Send + Sync + 'static` (`src/ceremonies.rs:20-48`), each method `impl Future<Output = …> + Send`; the sample implements it on sea-orm.

| Member | Contract |
|---|---|
| `type Passkey: Passkey` | the model of the application; what the ceremonies answer, and `Extension<S::Passkey>` behind `passkey_guard` |
| `get_passkey(credential_id: &str) -> Option<Self::Passkey>` | `:26`; `None` refuses (also the place to refuse a blocked owner) |
| `owner_passkeys(owner_id: &OwnerId) -> Vec<Self::Passkey>` | `:29` |
| `create_passkey(owner_id: &OwnerId, name: &str, user_handle: &str, registration: &RegistrationInfo) -> Option<Self::Passkey>` | `:33-39`; `None` refuses the enrolment |
| `save_counter(passkey: &Self::Passkey, counter: u32) -> Option<Self::Passkey>` | `:43-44`; the passkey as stored now, `None` refuses the login |
| `delete_passkey(passkey: &Self::Passkey) -> bool` | `:47` |

Sample (`samples/passkey_store.rs`): `SamplePasskeyStore { db: DatabaseConnection }` (`:15-17`); `get_passkey()` → `Entity::find_by_id().one()` (`:22-28`); `owner_passkeys()` → `filter(UserId.eq())`, `OwnerId::Text` → `[]` (`:30-39`); `create_passkey()` → `ActiveModel {…, active: true}.insert()`, `OwnerId::Text` → `None` (`:41-68`); `save_counter()` → `into_active_model()`, `counter` set, `update()` (`:70-76`); `delete_passkey()` → `delete()`, `rows_affected == 1` (`:78-84`).

## Webauthn

`Webauthn::new(config: WebauthnConfig)` (`src/webauthn.rs:81-83`), `Clone`, `Default`; on `webauthn-rs-core` 0.6.3. `headers` is the `HeaderMap` of the request: `WebauthnConfig::rp_id()`/`origin()` read its `Host` when the configuration leaves them out.

| Method | Return | Note |
|---|---|---|
| `creation_options(user_handle, user_name, user_display_name, enrolled_credentials: &[EnrolledCredential], headers)` | `Option<(PublicKeyCredentialCreationOptions, RegistrationState)>` | `user_handle` base64url, decoded; `enrolled_credentials` `{id: base64url, transports: Vec<String>}` → `excludeCredentials` with their transports put back (`:92-133`) |
| `request_options(headers)` | `Option<(PublicKeyCredentialRequestOptions, AuthenticationState)>` | `allowCredentials: []`: discoverable keys (`:137-149`) |
| `verify_registration(credential: &RegisterPublicKeyCredential, state: &RegistrationState, headers)` | `Option<RegistrationInfo>` | the columns to store (`:153-176`) |
| `verify_authentication(credential: &PublicKeyCredential, state: &AuthenticationState, credential_record: Credential, headers)` | `Option<AuthenticationResult>` | `counter()` is the new counter; the state is cloned and given the record (`set_allowed_credentials`) (`:180-207`) |
| `create_credential_record(credential_id, credential_public_key, counter, transports: &[String])` | `Option<Credential>` | id and COSE key decoded from base64url, `COSEKey` from its CBOR; `None` when a column does not decode (`:211-236`) |
| `core(headers)` | `Option<WebauthnCore>` | `new_unsafe_experts_only(rp_id, rp_id, [origin], timeout)`; `None` when the origin is not a URL (`:240-252`) |

`EnrolledCredential { id, transports }` (`:37`), `From<&P: Passkey>` (`:44-51`).

`RegistrationInfo` (`:57`), camelCase in JSON: `id`, `credential_public_key` (the COSE key as the authenticator wrote it, read in `authData` after the credential id, its length measured by CBOR), `counter`, `transports` (`response.transports` of the answer — `webauthn-rs-core` does not copy them), `credential_type`, `attestation_type` (`fmt` of the attestation object), `aaguid` (bytes 37–52 of `authData`; `None` for `00000000-0000-0000-0000-000000000000`) (`:257-292`). Measured on the ES256 and RS256 reference ceremonies: every field equals the reference credential (`tests/webauthn.rs`).

Options (measured, `tests/webauthn.rs`): `rp.name` = `rp.id` = rpId, `user` equal to the reference user, `pubKeyCredParams` `[{type: public-key, alg: -7}, {…, alg: -257}]`, `timeout`, `attestation: none`, `authenticatorSelection {residentKey: required, requireResidentKey: true, userVerification: required}`, `extensions {credProps: true}`, `challenge` 43 base64url characters (32 bytes).

## WebauthnConfig

`struct WebauthnConfig { rp_id: Option<String>, origin: Option<String>, timeout: u64, challenge_ttl: u64 }` (`src/config.rs:16-25`), `Default` with `DEFAULT_TIMEOUT` 60000 and `DEFAULT_CHALLENGE_TTL` 120 (`:8-11`, `:27-36`).

| Method | Answer |
|---|---|
| `rp_id(headers)` | configured, else the `Host` header without a numeric port, else `localhost` (`:41-50`) |
| `origin(headers)` | configured (trailing `/` removed), else `https://` + `Host`, else `https://` + rpId (`:55-61`); axum does not give the scheme |
| `host_of(headers)` | the `Host` header, `None` when absent or empty (`:64-70`) |

## PasskeyChallenges

`PasskeyChallenges::new(cache: C, webauthn: Webauthn)` with `C: ChallengeCache` (`src/challenges.rs:137-145`); `webauthn()`, `cache()` (`:147-153`).

| Method | Behaviour |
|---|---|
| `creation_options(user_id: impl Into<OwnerId>, user_handle, user_name, user_display_name, enrolled, headers)` | `Webauthn::creation_options`, then `store(challenge, Enrol, PendingChallenge{Some(user_id), Some(user_handle), Registration(state)})`; `None` if either fails (`:157-180`) |
| `request_options(headers)` | the same with `Login`, no owner, no user handle, `Authentication(state)` (`:184-193`) |
| `store(challenge, purpose, &PendingChallenge)` | JSON of the pending challenge, `cache.set(key, json, challenge_ttl s)`; `false` when not written (`:196-215`) |
| `take(challenge, purpose)` | `cache.get(key)`, `cache.delete(key)`, JSON parsed; `None` when absent, not removed or unreadable (`:219-227`) |
| `cache_key(challenge, purpose)` | `CACHE_KEY_PREFIX` + purpose + `_` + sha256 hex of the challenge (`:231-237`): `webauthn_challenge_<purpose>_<sha256>`, the key of `blackcube/webauthn` |

`trait ChallengeCache: Send + Sync + 'static` (`:67-76`): `set(key, value: String, ttl: Duration) -> bool`, `get(key) -> Option<String>`, `delete(key) -> bool`, each `impl Future + Send`.

`PendingChallenge` (`:88-131`): `new(user_id: Option<OwnerId>, user_handle: Option<String>, state: ChallengeState)` (`:98-104`), `user_id()`, `user_handle()` — the user handle of the enrolment options, stored with the passkey, `None` for a login (`:112-114`) — `registration_state()`, `authentication_state()`. `user_handle` is `#[serde(default)]` in the cached JSON. `ChallengeState` `Registration(RegistrationState)` / `Authentication(AuthenticationState)` (`:81`). `OwnerId` `Number(i64)` / `Text(String)`, untagged, `From<i64>`, `From<String>`, `From<&str>` (`:41-62`).

## Refusals (tests/webauthn.rs, tests/ceremonies.rs, against the reference of blackcube/webauthn)

| Ceremony | Refused (`None`) |
|---|---|
| registration | other challenge, other origin, other rpId, EdDSA, a challenge issued for another owner, a challenge never issued, a challenge already taken; an assertion posted as a registration does not parse (`missing field attestationObject`) |
| authentication | other challenge, other origin, altered signature, counter not above the stored one, a challenge already taken; an attestation posted as an assertion does not parse (`missing field signature`) |
| removal (`false`) | a passkey of another owner, a passkey already removed |

Counter rule of `webauthn-rs-core` (`core.rs`, `authenticate_credential`): checked when the stored or the answered counter is above 0; `require_valid_counter_value` is on. Backup flags: the record takes those of the answer's `authData` (byte 32, `0x08` eligible, `0x10` backed up) (`src/webauthn.rs:297-304`).
