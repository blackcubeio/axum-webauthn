# The login middleware

`passkey_guard` is an axum middleware (`route_layer`). Set on the route of the application that signs a user in, it
verifies the login with the ceremonies of the application; the handler only signs in the owner of the passkey it
receives.

```rust
let router = Router::new()
    .route("/auth/passkeys/token", post(sign_in))
    .route_layer(passkey_guard(ceremonies.clone(), refuse));
```

## What it does

The body is `{challenge, credential}`: the challenge of the login options, and what `navigator.credentials.get()`
returned, in its JSON form. The middleware reads the body itself (at most `LOGIN_BODY_LIMIT`, 64 KiB) as a
`LoginBody`.

1. calls `verify(&body, &headers)` of the ceremonies (see [ceremonies.md](ceremonies.md)): the challenge taken once,
   the passkey found and active, the signature verified, the new counter saved;
2. lets the request through: the passkey in its extensions (`Extension<S::Passkey>`, the passkey of the store), the
   body given back to the handler as it came.

A refused login is answered by `refuse()`, with no difference between the causes: telling them apart would tell a
stranger which keys exist. The cause is logged by the ceremonies, or by the middleware for a body that cannot be read
or is not a `LoginBody` (`tracing`).

## What the application writes

The ceremonies, and a function that refuses:

```rust
use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum_webauthn::{PasskeyCeremonies, passkey_guard};

fn refuse() -> Response {
    StatusCode::UNAUTHORIZED.into_response()
}

let ceremonies = Arc::new(PasskeyCeremonies::new(SamplePasskeyStore { db: db.clone() }, challenges));
let router = Router::new()
    .route("/auth/passkeys/token", post(sign_in))
    .route_layer(passkey_guard(ceremonies.clone(), refuse));
```

`refuse` is a plain function (`fn() -> Response`): it builds what the answer needs (a status, a body of the
application). The ceremonies are the ones the other handlers share, in their `Arc`.

## The handler

```rust
async fn sign_in(Extension(passkey): Extension<Passkey>) -> Json<Session> {
    let user_id = passkey.user_id;
    // the session or the token of the application
}
```

`get_passkey()` of the store is where an inactive owner is refused too: answer `None` for a passkey whose user is
blocked.

## Changing a step

| Piece | Default |
|---|---|
| `LOGIN_BODY_LIMIT` | `64 * 1024`, the largest body read |
| `PasskeyGuard` | the state of the middleware: the ceremonies and `refuse` |
| the passkey given to the handler | `Extension<S::Passkey>` |

A body of another shape (a form field, other names) is read by the handler, which then calls `verify()` itself with a
`LoginBody` it builds.
