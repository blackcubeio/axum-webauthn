# The login middleware

`passkey_guard` is an axum middleware (`route_layer`). Set on the route of the application that signs a user in, it
verifies the login; the handler only signs in the owner of the passkey it receives. The application tells it how to
find its passkeys, how to save their counter, and how to refuse: the trait `PasskeyLogin`.

```rust
let router = Router::new()
    .route("/auth/passkeys/token", post(sign_in))
    .route_layer(passkey_guard(Arc::new(login), challenges.clone()));
```

## What it does

The body is `{challenge, credential}`: the challenge of the login options, and what `navigator.credentials.get()`
returned, in its JSON form. The middleware reads the body itself (at most `LOGIN_BODY_LIMIT`, 64 KiB).

1. takes the challenge from the cache (`ChallengePurpose::Login`): it serves once;
2. finds the passkey with `get_passkey(credential.id)`;
3. refuses a passkey that is unknown or inactive;
4. verifies the signature against the public key and the counter of the passkey;
5. saves the new counter with `save_counter()`;
6. lets the request through: the passkey in its extensions (`Extension<L::Passkey>`), the body given back to the
   handler as it came.

Anything wrong at any step is answered by `refuse()`, with no difference between the causes: telling them apart would
tell a stranger which keys exist. The cause is logged as a warning (`tracing`).

## What the application writes

```rust
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum_webauthn::PasskeyLogin;

pub struct SamplePasskeyLogin {
    pub db: DatabaseConnection,
}

impl PasskeyLogin for SamplePasskeyLogin {
    type Passkey = Passkey;

    async fn get_passkey(&self, credential_id: &str) -> Option<Passkey> {
        PasskeyEntity::find_by_id(credential_id.to_string()).one(&self.db).await.ok().flatten()
    }

    async fn save_counter(&self, passkey: &Passkey, counter: u32) -> bool {
        let mut active_model = passkey.clone().into_active_model();

        active_model.counter = ActiveValue::Set(i32::try_from(counter).unwrap_or(i32::MAX));

        active_model.update(&self.db).await.is_ok()
    }

    fn refuse(&self) -> Response {
        StatusCode::UNAUTHORIZED.into_response()
    }
}
```

`get_passkey()` is where an inactive owner is refused too: answer `None` for a passkey whose user is blocked. A
counter that was not saved refuses the login. `refuse()` holds what the answer needs (a translated message, a body of
the application).

## The handler

```rust
async fn sign_in(Extension(passkey): Extension<Passkey>) -> Json<Session> {
    let user_id = passkey.user_id;
    // the session or the token of the application
}
```

## Without the middleware

`verify_passkey_login(&login, &challenges, &headers, &body)` runs steps 1 to 5 on a body the application read itself
(another route shape, a socket): the passkey, or `None`. A body of another shape is read by the application, which
then calls the steps one by one (`take`, `create_credential_record`, `verify_authentication`).
