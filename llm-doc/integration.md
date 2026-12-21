# axum-webauthn — Integration

## Split

- Crate: `Webauthn`, `WebauthnConfig`, `PasskeyChallenges`, the traits `ChallengeCache`, `Passkey`, `PasskeyLogin`, `PasskeyDevices`, the middleware `passkey_guard`, `PasskeyDevicesRefresh`, the command, the registry, the samples. No route, no table created, no database nor cache, no user model.
- Application: the configuration, a `ChallengeCache` on a shared store, the tables and models copied from `samples/` (owner column, foreign key to its users), its `PasskeyLogin`, its `PasskeyDevices`, its handlers (enrolment options and completion, login options, sign-in after the middleware, list and removal), the session or token, running `webauthn:refreshDevices`.

## Installation

```toml
[dependencies]
axum-webauthn = { version = "1.0", features = ["command"] }
```

The crate ships `src/`, `tests/*.rs` and `tests/support/` (not `tests/output/`, written by the tests), `samples/`, `external-data/`, `docs/`, `llm-doc/`, `README.md`, `CHANGELOG.md`, `LICENSE.md` (`Cargo.toml:14`): 2 694 883 bytes packaged on 2026-12-21.

## Wiring

```rust
let db = Database::connect(&database_url).await?;
let webauthn = Webauthn::new(WebauthnConfig {
    rp_id: Some("example.com".to_string()),
    origin: Some("https://example.com".to_string()),
    ..WebauthnConfig::default()
});
let challenges = Arc::new(PasskeyChallenges::new(RedisChallengeCache::connect(&redis_url).await?, webauthn));
let login = Arc::new(SamplePasskeyLogin { db: db.clone() });

let router = Router::new()
    .route("/auth/passkeys/token", post(sign_in))
    .route_layer(passkey_guard(login, challenges.clone()))
    .route("/auth/passkeys/challenge", post(login_options))
    .with_state(challenges);
```

## Routes (application, paths free)

| Route | Handler of the application |
|---|---|
| `POST /account/passkeys/challenge` (signed in) | `challenges.creation_options(user_id, …)` |
| `POST /account/passkeys` (signed in), body `{challenge, name, credential}` | `take(Enrol)` + owner check + `verify_registration()` + new row |
| `GET /account/passkeys` (signed in) | the rows of the owner |
| `DELETE /account/passkeys/:id` (signed in) | the row + owner check + delete |
| `POST /auth/passkeys/challenge` | `challenges.request_options()` |
| `POST /auth/passkeys/token`, body `{challenge, credential}` | `route_layer(passkey_guard(…))` then the sign-in handler reading `Extension<Passkey>` |

The browser side decodes the base64url fields into the native options and posts back the credential in base64url: `@blackcube/aurelia-webauthn` (npm) for Aurelia 2.

## Tests

- `cargo test --all-features`: `tests/webauthn.rs` 8, `tests/challenges.rs` 7, `tests/passkey.rs` 4, `tests/guard.rs` 7, `tests/devices.rs` 3, `tests/refresh_devices_command.rs` 2 (feature `command`, `Cargo.toml:42-44`) — 31 tests on 2026-12-21. No mock.
- The samples are compiled into the tests (`#[path]` modules of `tests/support/mod.rs:6-13`).
- MySQL: `DB_URL` in `.env` (gitignored, `.env.example`), read by `dotenvy`; `passkeys` and `passkeyDevices` dropped and created again from `samples/*.sql` by each test that needs them (`database()`, `tests/support/mod.rs:203-213`), under a lock (`DATABASE_LOCK`, `:199`): the tests of a file share the tables.
- Redis: `REDIS_URL`; a new connection per step (`redis_cache()`, `:164-171`), so a challenge is only found if the store outlives the instance.
- Reference: `tests/support/reference-ceremonies.data.json`, the constants of `tests/Support/ReferenceCeremonies.php` of `blackcube/webauthn` exported as JSON (the same file as `@blackcube/nestjs-webauthn`): `RP_ID` `webauthn.test`, `ORIGIN` `https://webauthn.test`, `USER_ID` `42`, `ES256`, `RS256`, `EDDSA`, `ALL`; `REFERENCE` (`:103`), `verified_ceremonies()` = ES256 and RS256 (`:108`).
- `webauthn-rs-core` draws its challenges: `registration_state()` / `authentication_state()` (`:140-153`) take a state it drew and put the challenge of the reference in its JSON — the state the cache would have held. `keep_login_challenge()` (`:187`) stores it under the key of the reference challenge.

CI (`.gitlab-ci.yml`): `cargo fmt --check`, `cargo clippy --all-features --all-targets -- -D warnings`, `cargo test --all-features` on `rust:1.99-slim-bookworm`, with `mysql:8.4` and `redis:7` as services of the job (`DB_URL`, `REDIS_URL` set there).

```bash
cargo test --all-features
cargo clippy --all-features --all-targets -- -D warnings
cargo fmt --check
```

A reference ceremony is a measurement: never edit one to make a test pass.
