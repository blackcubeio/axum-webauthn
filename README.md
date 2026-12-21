# axum-webauthn

Passkeys for axum: the code of the passkey routes (enrolment, list, removal, login) on `webauthn-rs-core`,
single-use challenges kept in the cache of the application, a login middleware, and the catalogue of authenticator
models. The application gives its passkey model and its store, calls the method of each route in its own handlers, and
keeps its users, its tables and its session, through traits. The Rust port of `blackcube/webauthn`: the same JSON
contract, the same tables, the same rows.

Documentation: [docs/](https://github.com/blackcubeio/axum-webauthn/blob/main/docs/index.md) for developers,
[llm-doc/](https://github.com/blackcubeio/axum-webauthn/blob/main/llm-doc/index.md) for LLMs — both shipped in the
crate as well.

## Installation

```toml
[dependencies]
axum-webauthn = "1.0"
```

It works with `axum` `0.8`. The feature `command` adds the command line `webauthn:refreshDevices` (clap 4).

## Usage

The application implements four traits (`Passkey`, `PasskeyStore`, `ChallengeCache`, `PasskeyDevices`) — the samples
do it with sea-orm and Redis: copy them (`samples/passkey.rs`, `samples/passkey_store.rs`, `samples/passkey_device.rs`,
`samples/redis_challenge_cache.rs`) with the tables (`samples/passkeys.sql`, `samples/passkey-devices.sql`). The
ceremonies (`PasskeyCeremonies`) are built once, on the store and the challenges, and shared by the handlers (`Arc`).
Then each handler calls the method of its route:

```rust
let creation_options = ceremonies.enrol_options(user_id, &user_handle, &user_name, &user_display_name, &headers).await;
let passkey = ceremonies.enrol(user_id, &enrolment_body, &headers).await;   // None when refused
let passkeys = ceremonies.passkeys(user_id).await;
let removed = ceremonies.remove(user_id, &id).await;
let request_options = ceremonies.login_options(&headers).await;
let passkey = ceremonies.verify(&login_body, &headers).await;               // None when refused
```

The login can also be verified by the middleware, on the route that signs in:

```rust
// the browser posts {challenge, credential}: the middleware verifies it, the handler of the application signs in
let router = Router::new()
    .route("/auth/passkeys/token", post(sign_in))
    .route_layer(passkey_guard(ceremonies.clone(), refuse));

fn refuse() -> Response {
    StatusCode::UNAUTHORIZED.into_response()
}

async fn sign_in(Extension(passkey): Extension<Passkey>) -> Json<Session> {
    let user_id = passkey.user_id;   // the verified passkey, its counter saved
    // the session or the token of the application
}
```

| Topic | | |
|---|---|---|
| Ceremonies | `PasskeyCeremonies` and `PasskeyStore`, the routes; `Webauthn`, `WebauthnConfig`, `PasskeyChallenges`, `ChallengeCache` beneath | [docs/ceremonies.md](docs/ceremonies.md) |
| Passkeys | the trait `Passkey`, the sample table and model | [docs/passkeys.md](docs/passkeys.md) |
| Login middleware | `passkey_guard`: the login on the route that signs in, what the application writes | [docs/guard.md](docs/guard.md) |
| Devices | `webauthn:refreshDevices <path>`, `PasskeyDevicesRefresh`, `PasskeyDevices`, the AAGUID registry | [docs/devices.md](docs/devices.md) |

ES256 and RS256 only: `webauthn-rs-core` does not verify EdDSA, which the other ports also offer.

## Related packages

| Package | |
|---|---|
| [`blackcube/webauthn`](https://packagist.org/packages/blackcube/webauthn) ([GitHub](https://github.com/blackcubeio/webauthn)) | the same ceremonies for a Yii3 application |
| [`@blackcube/nestjs-webauthn`](https://www.npmjs.com/package/@blackcube/nestjs-webauthn) ([GitHub](https://github.com/blackcubeio/nestjs-webauthn)) | the same ceremonies for a NestJS application |
| [`@blackcube/aurelia-webauthn`](https://www.npmjs.com/package/@blackcube/aurelia-webauthn) ([GitHub](https://github.com/blackcubeio/aurelia-webauthn)) | the browser side for Aurelia 2: a service and two attributes that run the ceremonies |

## Tests

```bash
cargo test --all-features
```

A MySQL test database, a local Redis, and the reference ceremonies of `blackcube/webauthn`, captured with Chromium;
no mock. See [docs/installation.md](docs/installation.md).

## License

BSD-3-Clause, see [LICENSE.md](LICENSE.md).
