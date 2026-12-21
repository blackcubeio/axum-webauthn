# axum-webauthn — Login middleware

`passkey_guard(ceremonies: Arc<PasskeyCeremonies<S, C>>, refuse: fn() -> Response)` (`src/guard.rs:39-58`), `S: PasskeyStore`, `C: ChallengeCache`: an axum layer (`from_fn_with_state` on `PasskeyGuard<S, C>`, `:57`) for `route_layer`. The axum form of the `AbstractPasskeyMiddleware` of `blackcube/webauthn`.

## State

`PasskeyGuard<S, C> { ceremonies: Arc<PasskeyCeremonies<S, C>>, refuse: fn() -> Response }` (`:21-24`), `Clone` by hand (`:26-33`): the `Arc` cloned, no bound on `S`/`C`.

## The middleware (guard, `:60-94`)

Reads the body (`to_bytes`, at most `LOGIN_BODY_LIMIT` = 64 KiB, `:18`, `:69`), parses it as `LoginBody` (`:71`), runs `ceremonies.verify(&login_body, &parts.headers)` (`:73`, see `ceremonies.md`); a passkey → the request rebuilt with the same bytes (`Body::from`, `:88`), the passkey inserted in its extensions (`:89`), `next.run`; anything else → `(refuse)()` (`:92`). One answer for every cause; the causes of a refused login are logged by the ceremonies.

| Refusal of the middleware itself | Log (warn) |
|---|---|
| the body cannot be read (over the limit, broken stream) | `Passkey login refused: the body cannot be read: <error>` (`:82`) |
| the body is not a `LoginBody` (`challenge` string, `credential` parsing as `proto::PublicKeyCredential`) | `Passkey login refused: the body carries no challenge and credential: <error>` (`:76`) |

## What the application gives

| Argument | Contract |
|---|---|
| `ceremonies` | the `Arc<PasskeyCeremonies<S, C>>` its handlers share; `S::Passkey` is put on the request as `Extension<S::Passkey>` |
| `refuse` | `fn() -> Response`, a plain function (no capture); one answer for every cause |

## Extension

The handler reads `Extension<S::Passkey>` (the model of the application, `Extension<Passkey>` with the sample) and signs in its owner; the body is still readable by the handler (`String`, `Json<…>`). A blocked owner is refused by `get_passkey()` of the store, or by the handler.

## Sample

No sample file: `refuse` is a function of the application, as in `tests/guard.rs:32-34` (`StatusCode::UNAUTHORIZED.into_response()`); the ceremonies are built on `samples/passkey_store.rs` (`tests/support/mod.rs:191-193`).

## Route

```rust
Router::new()
    .route("/auth/passkeys/token", post(sign_in))
    .route_layer(passkey_guard(ceremonies.clone(), refuse))

async fn sign_in(Extension(passkey): Extension<Passkey>, body: String) -> … { … }
```

Without the middleware, the sign-in handler reads `Json<LoginBody>` and calls `verify()` itself.

## Tests (tests/guard.rs, 7 tests)

On a real `Router` (`tower::ServiceExt::oneshot`): the ES256 and RS256 reference logins reach the handler with the passkey of owner 42 and the body intact, counter saved at 2; `401` for: a replayed challenge, a challenge never issued, an inactive passkey, an altered signature, a body without credential or not an object, an EdDSA passkey — the counter checked unchanged after the replayed challenge, the altered signature and the EdDSA passkey.
