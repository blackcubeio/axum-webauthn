# axum-webauthn — Integration

## Split

- Crate: the ceremonies (`PasskeyCeremonies`, the code of the routes), `Webauthn`, `WebauthnConfig`, `PasskeyChallenges`, the traits `ChallengeCache`, `Passkey`, `PasskeyStore`, `PasskeyDevices`, the middleware `passkey_guard`, `PasskeyDevicesRefresh`, the command, the registry, the samples. No route, no handler, no table created, no database nor cache, no user model.
- Application: the configuration, a `ChallengeCache` on a shared store, the tables and models copied from `samples/` (owner column, foreign key to its users), its `PasskeyStore`, its `PasskeyDevices`, its handlers (each calls the method of its route and answers), the refusal of the middleware, the session or token, running `webauthn:refreshDevices`.

## Installation

```toml
[dependencies]
axum-webauthn = { version = "1.0", features = ["command"] }
```

The crate ships `src/`, `tests/*.rs` and `tests/support/` (not `tests/output/`, written by the tests), `samples/`, `external-data/`, `docs/`, `llm-doc/`, `README.md`, `CHANGELOG.md`, `LICENSE.md` (`Cargo.toml:14`): 2 702 680 bytes packaged on 2026-12-21.

## Wiring

```rust
let db = Database::connect(&database_url).await?;
let webauthn = Webauthn::new(WebauthnConfig {
    rp_id: Some("example.com".to_string()),
    origin: Some("https://example.com".to_string()),
    ..WebauthnConfig::default()
});
let challenges = PasskeyChallenges::new(RedisChallengeCache::connect(&redis_url).await?, webauthn);
let ceremonies = Arc::new(PasskeyCeremonies::new(SamplePasskeyStore { db: db.clone() }, challenges));

let router = Router::new()
    .route("/auth/passkeys/token", post(sign_in))
    .route_layer(passkey_guard(ceremonies.clone(), refuse))
    .route("/auth/passkeys/challenge", post(login_options))
    .route("/account/passkeys", post(create))
    .route("/account/passkeys/{id}", delete(remove))
    .with_state(ceremonies);
```

The handlers take `State<Arc<PasskeyCeremonies<SamplePasskeyStore, RedisChallengeCache>>>`; `refuse` is a `fn() -> Response`.

## Routes (application, paths free)

| Route | Handler of the application calls | Answer of the handler (its choice) |
|---|---|---|
| `POST /account/passkeys/challenge` (signed in) | `enrol_options(user_id, &user_handle, &user_name, &user_display_name, &headers)` | `None` → 503, else the options as JSON |
| `POST /account/passkeys` (signed in), `Json<EnrolmentBody>` `{challenge, name, credential}` | `enrol(user_id, &body, &headers)` | `None` → 422, else the passkey |
| `GET /account/passkeys` (signed in) | `passkeys(user_id)` | the list |
| `DELETE /account/passkeys/{id}` (signed in) | `remove(user_id, &id)` | `false` → 404, else 204 |
| `POST /auth/passkeys/challenge` | `login_options(&headers)` | `None` → 503, else the options as JSON |
| `POST /auth/passkeys/token`, `Json<LoginBody>` `{challenge, credential}` | `verify(&body, &headers)`, or `route_layer(passkey_guard(…))` then `Extension<Passkey>` | `None` → 401, else the session or token |

The owner is the one of the session or the token of the application, never a value of the body. Paths with a parameter are written `{id}` in axum 0.8.

The browser side decodes the base64url fields into the native options and posts back the credential in base64url: `@blackcube/aurelia-webauthn` (npm) for Aurelia 2.

## Tests

- `cargo test --all-features`: `tests/webauthn.rs` 8, `tests/challenges.rs` 7, `tests/passkey.rs` 4, `tests/ceremonies.rs` 8, `tests/guard.rs` 7, `tests/devices.rs` 3, `tests/refresh_devices_command.rs` 2 (feature `command`, `Cargo.toml:42-44`) — 39 tests on 2026-12-21. No mock.
- The samples are compiled into the tests (`#[path]` modules of `tests/support/mod.rs:6-13`).
- MySQL: `DB_URL` in `.env` (gitignored, `.env.example`), read by `dotenvy`; `passkeys` and `passkeyDevices` dropped and created again from `samples/*.sql` by each test that needs them (`database()`, `tests/support/mod.rs:232-242`), under a lock (`DATABASE_LOCK`, `:228`): the tests of a file share the tables.
- Redis: `REDIS_URL`; a new connection per step (`redis_cache()`, `:168-175`), so a challenge is only found if the store outlives the instance.
- Reference: `tests/support/reference-ceremonies.data.json`, the constants of `tests/Support/ReferenceCeremonies.php` of `blackcube/webauthn` exported as JSON (the same file as `@blackcube/nestjs-webauthn`): `RP_ID` `webauthn.test`, `ORIGIN` `https://webauthn.test`, `USER_ID` `42`, `ES256`, `RS256`, `EDDSA`, `ALL`; `REFERENCE` (`:107`), `verified_ceremonies()` = ES256 and RS256 (`:112`).
- `webauthn-rs-core` draws its challenges: `registration_state()` / `authentication_state()` (`:144-157`) take a state it drew and put the challenge of the reference in its JSON — the state the cache would have held. `keep_enrol_challenge()` (`:197-210`, with the owner and the user handle of the reference options) and `keep_login_challenge()` (`:213-225`) store it under the key of the reference challenge. `passkey_ceremonies()` (`:191-193`) builds the ceremonies on `SamplePasskeyStore` and the local Redis.

CI (`.gitlab-ci.yml`): `cargo fmt --check`, `cargo clippy --all-features --all-targets -- -D warnings`, `cargo test --all-features` on `rust:1.99-slim-bookworm`, with `mysql:8.4` and `redis:7` as services of the job (`DB_URL`, `REDIS_URL` set there).

```bash
cargo test --all-features
cargo clippy --all-features --all-targets -- -D warnings
cargo fmt --check
```

A reference ceremony is a measurement: never edit one to make a test pass.
