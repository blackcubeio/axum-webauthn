# axum-webauthn — Login middleware

`passkey_guard(login: Arc<L>, challenges: Arc<PasskeyChallenges<C>>)` (`src/guard.rs:61-80`), `L: PasskeyLogin`, `C: ChallengeCache`: an axum layer (`from_fn_with_state` on `PasskeyGuard<L, C>`, `:42-54`) for `route_layer`. The axum form of the `AbstractPasskeyMiddleware` of `blackcube/webauthn`; the split trait-of-the-application / middleware-of-the-crate is the one of `axum-socketio-rest` (`SocketIoBearer` + `bearer_guard`).

## PasskeyLogin

`trait PasskeyLogin: Send + Sync + 'static` (`:26-39`).

| Member | Contract |
|---|---|
| `type Passkey: Passkey` | put on the request as `Extension<Self::Passkey>` |
| `get_passkey(credential_id) -> impl Future<Output = Option<Self::Passkey>> + Send` | `:32`; `None` refuses (also the place to refuse a blocked owner) |
| `save_counter(passkey, counter: u32) -> impl Future<Output = bool> + Send` | `:35`; `false` refuses |
| `refuse() -> Response` | `:38`; one answer for every cause |

## The middleware (guard, `:82-115`)

Reads the body (`to_bytes`, at most `LOGIN_BODY_LIMIT` = 64 KiB, `:22`), runs `verify_passkey_login`; a passkey → the request rebuilt with the same bytes (`Body::from`, `:109`), the passkey inserted in its extensions (`:110`), `next.run`; anything else → `login.refuse()` (`:113`).

## verify_passkey_login (`:120-169`)

| Step | Line | Refusal log |
|---|---|---|
| body JSON with `challenge` string and `credential` parsing as `proto::PublicKeyCredential` (`login_body_of`, `:172-178`) | `:127-130` | warn `Passkey login refused: the body carries no challenge and credential` (`:164`) |
| `challenges.take(challenge, ChallengePurpose::Login)` | `:130` | warn `Passkey login refused: no pending challenge` (`:160`) |
| `login.get_passkey(credential.id)` (only when a challenge was pending), active | `:131-132` | warn `Passkey login refused: unknown or inactive passkey <id>` (`:156`) |
| `create_credential_record()` from the columns (`transport_list()`), `verify_authentication(credential, authentication_state, record, headers)` | `:134-145` | logged by `Webauthn` (`WebAuthn login refused: …`) |
| `login.save_counter(passkey, result.counter())` | `:148` | error `Passkey login refused: the counter of <id> was not saved` (`:151`) |

Answers the passkey, or `None`. The challenge is consumed before the passkey is read: a refused login cannot be retried with the same challenge. A body that cannot be read is logged `Passkey login refused: the body cannot be read: …` (`:103`).

## Sample (samples/passkey_login.rs)

`SamplePasskeyLogin { db: DatabaseConnection }`: `get_passkey()` → `Entity::find_by_id().one()` (`:18-24`); `save_counter()` → `into_active_model()`, `counter` set, `update()` (`:26-32`); `refuse()` → `StatusCode::UNAUTHORIZED` (`:34-36`).

## Route

```rust
Router::new()
    .route("/auth/passkeys/token", post(sign_in))
    .route_layer(passkey_guard(Arc::new(login), challenges.clone()))

async fn sign_in(Extension(passkey): Extension<Passkey>, body: String) -> … { … }
```

## Tests (tests/guard.rs, 7 tests)

On a real `Router` (`tower::ServiceExt::oneshot`): the ES256 and RS256 reference logins reach the handler with the passkey of owner 42 and the body intact, counter saved at 2; `401` and counter unchanged for: a replayed challenge, a challenge never issued, an inactive passkey, an altered signature, a body without credential or not an object, an EdDSA passkey.
