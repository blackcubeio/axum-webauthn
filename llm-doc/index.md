# axum-webauthn — LLM index

**Role:** passkeys that an axum application adds to itself: the options of the two WebAuthn ceremonies and their verification (`Webauthn`, on `webauthn-rs-core`), single-use challenges drawn with the options and kept with their state in the cache of the application (`PasskeyChallenges`, trait `ChallengeCache`), what the login reads of a stored passkey (trait `Passkey`), a login middleware (`passkey_guard`, trait `PasskeyLogin`), and the catalogue of authenticator models (`PasskeyDevicesRefresh`, trait `PasskeyDevices`, `RefreshDevicesCommand`). Not a server: no route, no table created, no database nor cache dependency; the application routes, owns the users and the tables, implements the traits (the samples do it with sea-orm and Redis), and signs the user in. The Rust port of `blackcube/webauthn`: same JSON contract, same tables, same rows — ES256 and RS256 only.

## Crate card

| | |
|---|---|
| Crate | `axum-webauthn` 1.0.0, edition 2024, `rust-version` 1.94 (`Cargo.toml:2-5`) |
| Exports | `src/lib.rs:20-34`: `Webauthn`, `WebauthnConfig`, `ALGORITHMS`, `EnrolledCredential`, `RegistrationInfo`, `PasskeyChallenges`, `PendingChallenge`, `ChallengeState`, `ChallengePurpose`, `OwnerId`, `ChallengeCache`, `CACHE_KEY_PREFIX`, `Passkey`, `PasskeyLogin`, `PasskeyGuard`, `passkey_guard`, `verify_passkey_login`, `LOGIN_BODY_LIMIT`, `PasskeyDevices`, `PasskeyDevice`, `PasskeyDevicesRefresh`, `RefreshResult`, `RefreshError`, `RegistryEntry`, `REGISTRY`, `DEFAULT_TIMEOUT`, `DEFAULT_CHALLENGE_TTL`, `proto` (the types of `webauthn-rs-core`); `RefreshDevicesCommand` with the feature `command` |
| Types | `Webauthn` (`src/webauthn.rs:66`), `WebauthnConfig` (`src/config.rs:16`), `PasskeyChallenges` (`src/challenges.rs:126`), `PendingChallenge` (`:90`), `ChallengePurpose` `Enrol`/`Login` (`:24`), `OwnerId` `Number(i64)`/`Text(String)` (`:41`), trait `ChallengeCache` (`:67`), trait `Passkey` (`src/passkey.rs:6`), trait `PasskeyLogin` (`src/guard.rs:26`), `passkey_guard` (`:61-80`), trait `PasskeyDevices` (`src/devices.rs:53`), `PasskeyDevicesRefresh` (`:100`), `RefreshDevicesCommand` (`src/command.rs:20`) |
| Samples (compiled by the tests only) | `samples/passkeys.sql`, `samples/passkey-devices.sql` (the DDL of the migrations of `blackcube/webauthn` on MySQL), `samples/passkey.rs`, `samples/passkey_login.rs`, `samples/passkey_device.rs` (sea-orm 2), `samples/redis_challenge_cache.rs` (redis 1.8) |
| Data | `external-data/combined_aaguid.json` (AAGUID registry, 321 models, 5 723 115 bytes, the same file as `blackcube/webauthn`), built in as `REGISTRY` (`src/devices.rs:18`) |
| Defaults | `timeout` 60000 ms, `challenge_ttl` 120 s (`src/config.rs:8-11`), `rp_id` from the `Host` header without port else `localhost` (`:41-50`), `origin` `https://<host>` else `https://<rp_id>` (`:55-61`); the challenge is 32 bytes, drawn by `webauthn-rs-core` |
| Requires | `axum` 0.8, `webauthn-rs-core` 0.6.3, `serde_cbor_2` 0.13, `base64` 0.22, `sha2`, `hex`, `tower` 0.5, `tracing`, `url`; `clap` 4 with the feature `command` (`Cargo.toml:21-33`) |
| License | BSD-3-Clause |

## Rules

- Bytes cross the wire and are stored in base64url without padding: challenge, credential id, public key, user handle. Options are answered in the JSON forms of the browser API, as `webauthn-rs-core` serialises them (`proto::PublicKeyCredentialCreationOptions`, `PublicKeyCredentialRequestOptions`).
- Algorithms ES256 (-7), RS256 (-257), in this order (`src/webauthn.rs:25`). EdDSA is not offered: `webauthn-rs-core` 0.6.3 refuses its keys (`SshPublicKeyEDUnsupported`, its `crypto.rs:490-512`). User verification required, resident key required, attestation `none`, `credProps` at enrolment, relying party name = its identifier (`src/webauthn.rs:82-123`, `:230-242`).
- The challenge is drawn by `webauthn-rs-core` with the options; `PasskeyChallenges::creation_options()` / `request_options()` keep it with the state that verifies the answer (`src/challenges.rs:146-178`). A verification uses that state — the server's copy — never the challenge of `clientDataJSON`.
- `take()` deletes the challenge at its first read, verified or not (`src/challenges.rs:204-212`); the purpose is part of the key `webauthn_challenge_<purpose>_<sha256 hex>` (`:216-222`): a challenge issued for `Enrol` is not found for `Login`.
- The `ChallengeCache` must outlive the request and be shared by the instances: a map in the memory of one process loses the challenge.
- A refused ceremony is `None`, never a panic: `verify_registration()` (`src/webauthn.rs:143-166`), `verify_authentication()` (`:170-197`); the reason is logged as a warning (`:157`, `:161`, `:188`, `:192`).
- The table keeps no backup flags: the stored key takes those of the answer before `webauthn-rs-core` compares them (`src/webauthn.rs:287-294`), so a synchronised passkey signs in as with the other ports.
- The owner of a passkey is the application's: not in the trait `Passkey`; `OwnerId` carries it in a pending enrolment.
- No foreign key from `passkeys.aaguid` to `passkeyDevices`: the AAGUID is resolved when shown.
- The application implements, the crate verifies: every step is a public function, callable on its own.

## Parts

| File | Content | Read when |
|---|---|---|
| `ceremonies.md` | `Webauthn`, `WebauthnConfig`, `PasskeyChallenges`, `ChallengeCache`: signatures, options, enrolment and login flows, the record from a stored passkey, refusals. | before writing an enrolment or login handler |
| `passkeys.md` | The trait `Passkey`, the sample table and model. | before creating the table or the model of the application |
| `guard.md` | `passkey_guard`, `PasskeyLogin`, `verify_passkey_login`: steps, logs, the sample. | before plugging the login |
| `devices.md` | `PasskeyDevicesRefresh`, `PasskeyDevices`, `RefreshDevicesCommand`, the registry, the table. | before showing the model of a passkey |
| `integration.md` | Cargo, the configuration, the cache, samples, routes, tests and their references. | before plugging the crate in or running its tests |
| `extension.md` | What the application implements, what it can replace, how a change is made. | before changing or extending the crate |
