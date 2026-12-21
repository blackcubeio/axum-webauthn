# axum-webauthn — Ceremonies

## Webauthn

`Webauthn::new(config: WebauthnConfig)` (`src/webauthn.rs:71-73`), `Clone`, `Default`; on `webauthn-rs-core` 0.6.3. `headers` is the `HeaderMap` of the request: `WebauthnConfig::rp_id()`/`origin()` read its `Host` when the configuration leaves them out.

| Method | Return | Note |
|---|---|---|
| `creation_options(user_handle, user_name, user_display_name, enrolled_credentials: &[EnrolledCredential], headers)` | `Option<(PublicKeyCredentialCreationOptions, RegistrationState)>` | `user_handle` base64url, decoded; `enrolled_credentials` `{id: base64url, transports: Vec<String>}` → `excludeCredentials` with their transports put back (`:82-123`) |
| `request_options(headers)` | `Option<(PublicKeyCredentialRequestOptions, AuthenticationState)>` | `allowCredentials: []`: discoverable keys (`:127-139`) |
| `verify_registration(credential: &RegisterPublicKeyCredential, state: &RegistrationState, headers)` | `Option<RegistrationInfo>` | the columns to store (`:143-166`) |
| `verify_authentication(credential: &PublicKeyCredential, state: &AuthenticationState, credential_record: Credential, headers)` | `Option<AuthenticationResult>` | `counter()` is the new counter; the state is cloned and given the record (`set_allowed_credentials`) (`:170-197`) |
| `create_credential_record(credential_id, credential_public_key, counter, transports: &[String])` | `Option<Credential>` | id and COSE key decoded from base64url, `COSEKey` from its CBOR; `None` when a column does not decode (`:201-226`) |
| `core(headers)` | `Option<WebauthnCore>` | `new_unsafe_experts_only(rp_id, rp_id, [origin], timeout)`; `None` when the origin is not a URL (`:230-242`) |

`RegistrationInfo` (`:47`), camelCase in JSON: `id`, `credential_public_key` (the COSE key as the authenticator wrote it, read in `authData` after the credential id, its length measured by CBOR), `counter`, `transports` (`response.transports` of the answer — `webauthn-rs-core` does not copy them), `credential_type`, `attestation_type` (`fmt` of the attestation object), `aaguid` (bytes 37–52 of `authData`; `None` for `00000000-0000-0000-0000-000000000000`) (`:247-282`). Measured on the ES256 and RS256 reference ceremonies: every field equals the reference credential (`tests/webauthn.rs`).

Options (measured, `tests/webauthn.rs`): `rp.name` = `rp.id` = rpId, `user` equal to the reference user, `pubKeyCredParams` `[{type: public-key, alg: -7}, {…, alg: -257}]`, `timeout`, `attestation: none`, `authenticatorSelection {residentKey: required, requireResidentKey: true, userVerification: required}`, `extensions {credProps: true}`, `challenge` 43 base64url characters (32 bytes).

## WebauthnConfig

`struct WebauthnConfig { rp_id: Option<String>, origin: Option<String>, timeout: u64, challenge_ttl: u64 }` (`src/config.rs:16-25`), `Default` with `DEFAULT_TIMEOUT` 60000 and `DEFAULT_CHALLENGE_TTL` 120 (`:8-11`, `:27-36`).

| Method | Answer |
|---|---|
| `rp_id(headers)` | configured, else the `Host` header without a numeric port, else `localhost` (`:41-50`) |
| `origin(headers)` | configured (trailing `/` removed), else `https://` + `Host`, else `https://` + rpId (`:55-61`); axum does not give the scheme |
| `host_of(headers)` | the `Host` header, `None` when absent or empty (`:64-70`) |

## PasskeyChallenges

`PasskeyChallenges::new(cache: C, webauthn: Webauthn)` with `C: ChallengeCache` (`src/challenges.rs:126-134`); `webauthn()`, `cache()`.

| Method | Behaviour |
|---|---|
| `creation_options(user_id: impl Into<OwnerId>, user_handle, user_name, user_display_name, enrolled, headers)` | `Webauthn::creation_options`, then `store(challenge, Enrol, PendingChallenge{Some(user_id), Registration(state)})`; `None` if either fails (`:146-165`) |
| `request_options(headers)` | the same with `Login`, no owner, `Authentication(state)` (`:169-178`) |
| `store(challenge, purpose, &PendingChallenge)` | JSON of the pending challenge, `cache.set(key, json, challenge_ttl s)`; `false` when not written (`:181-200`) |
| `take(challenge, purpose)` | `cache.get(key)`, `cache.delete(key)`, JSON parsed; `None` when absent, not removed or unreadable (`:204-212`) |
| `cache_key(challenge, purpose)` | `CACHE_KEY_PREFIX` + purpose + `_` + sha256 hex of the challenge (`:216-222`): `webauthn_challenge_<purpose>_<sha256>`, the key of `blackcube/webauthn` |

`trait ChallengeCache: Send + Sync + 'static` (`:67-76`): `set(key, value: String, ttl: Duration) -> bool`, `get(key) -> Option<String>`, `delete(key) -> bool`, each `impl Future + Send`.

`PendingChallenge` (`:90-120`): `new(user_id: Option<OwnerId>, state: ChallengeState)`, `user_id()`, `registration_state()`, `authentication_state()`. `ChallengeState` `Registration(RegistrationState)` / `Authentication(AuthenticationState)` (`:81`). `OwnerId` untagged, `From<i64>`, `From<String>`, `From<&str>` (`:41-62`).

## Enrolment flow (application handlers)

1. Options: `user_handle` = base64url of an internal id (no personal data); `enrolled` from the passkeys of the owner (`transport_list()`); answer `challenges.creation_options(user_id, …).await`.
2. Completion, body `{challenge, name, credential}`: `take(challenge, Enrol)`; refuse when `None` or `user_id() != Some(&OwnerId::Number(user_id))`; `webauthn().verify_registration(&credential, registration_state, &headers)`; refuse when `None`.
3. Store the `RegistrationInfo` fields in the columns (`transports.join(",")`), `userHandle` = the one given, `active` true.

## Login flow

1. Options: `challenges.request_options(&headers).await`.
2. Verification, body `{challenge, credential}`: `passkey_guard` (see `guard.md`), which does `take(Login)` → `get_passkey(credential.id)` → active check → `create_credential_record()` from the columns → `verify_authentication()` → `save_counter()`.

## Refusals (tests/webauthn.rs, against the reference of blackcube/webauthn)

| Ceremony | Refused (`None`) |
|---|---|
| registration | other challenge, other origin, other rpId, EdDSA; an assertion posted as a registration does not parse (`missing field attestationObject`) |
| authentication | other challenge, other origin, altered signature, counter not above the stored one; an attestation posted as an assertion does not parse (`missing field signature`) |

Counter rule of `webauthn-rs-core` (`core.rs`, `authenticate_credential`): checked when the stored or the answered counter is above 0; `require_valid_counter_value` is on. Backup flags: the record takes those of the answer's `authData` (byte 32, `0x08` eligible, `0x10` backed up) (`src/webauthn.rs:287-294`).
