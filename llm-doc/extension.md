# axum-webauthn — Extension

The crate is built to be implemented, not configured: the application writes the traits that know its tables, its
cache and its users, and calls the ceremonies of the routes in its own handlers; every step of the crate is a public
function it can call on its own.

## What the application implements

| Trait | Must implement | Sample |
|---|---|---|
| `ChallengeCache` | `set`, `get`, `delete` | `samples/redis_challenge_cache.rs` (Redis) |
| `Passkey` | `id`, `owner_id`, `name`, `credential_public_key`, `counter`, `transports`, `is_active` (`transport_list` is given) | `samples/passkey.rs` (sea-orm `Model`) |
| `PasskeyStore` | `type Passkey`, `get_passkey`, `owner_passkeys`, `create_passkey`, `save_counter`, `delete_passkey` | `samples/passkey_store.rs` |
| `PasskeyDevices` | `save_devices` | `samples/passkey_device.rs` |

## What the application can replace

| Piece | How |
|---|---|
| the refusal of the middleware | the `fn() -> Response` given to `passkey_guard` |
| the middleware | `PasskeyCeremonies::verify()` in the handler, on a `LoginBody` the application reads or builds |
| a route | the steps one by one, from `ceremonies.challenges()`: `PasskeyChallenges::creation_options` / `request_options` / `take`, `Webauthn::verify_registration`, `Webauthn::create_credential_record`, `Webauthn::verify_authentication`, then the store |
| the options | `Webauthn::creation_options` / `request_options` give the state; `PasskeyChallenges::store` keeps it under the key of the challenge |
| the cache key | `PasskeyChallenges::cache_key` is public; another key means another `ChallengeCache` that rewrites it |
| the engine | `Webauthn::core(headers)` gives the `WebauthnCore` of the request for a ceremony the crate does not cover |
| the refresh | `writable_directory`, `clean_icons`, `read_registry`, `write_icon`, `is_icon_file` are public associated functions |
| the command output | call `PasskeyDevicesRefresh::refresh` and print the `RefreshResult` |

## Changing the crate

In this order:

1. A change of the JSON contract (option fields, body `{challenge, credential}`, base64url) is a change of `blackcube/webauthn` and of the browser side too: the PHP is the pilot.
2. Change `src/`.
3. `cargo test --all-features`: every reference ceremony is still accepted (ES256, RS256), every reference refusal still refused; new ceremonies come from `tests/Support/capture.cjs` of `blackcube/webauthn`, exported again, never by hand.
4. `cargo clippy --all-features --all-targets -- -D warnings`, `cargo fmt`.
5. Document it in the page of `docs/` and the part of `llm-doc/` it belongs to, and in `README.md` if the table of topics changes; the docs of `blackcube/webauthn` and `@blackcube/nestjs-webauthn` follow the same change.

Conventions of the existing code to copy: explicit comparisons (`== true`, `== false`, `bool_comparison` allowed in `Cargo.toml`), one result per function built then returned, `Option` for a refusal with the reason logged by `tracing`, traits with `impl Future<Output = …> + Send` methods (as `axum-socketio-rest`), English doc comments that state the rule.

## Not extensible

| Element | Reason |
|---|---|
| encoding | base64url without padding, the browser API and the stored columns depend on it |
| the challenge | drawn by `webauthn-rs-core`, verified from its state, taken once |
| the algorithms | ES256 and RS256: `webauthn-rs-core` 0.6.3 does not verify EdDSA |
| routes, handlers, tables created | none in the crate: the application's; the crate gives the code each handler calls |
