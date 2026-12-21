# The ceremonies

The passkey routes are written in the crate, once: `PasskeyCeremonies` holds what each route does. The application
gives it its store of passkeys, and each of its handlers calls the method of its route, then answers what it wants (a
status, a token, a session).

| Type | Role |
|---|---|
| `PasskeyCeremonies` | the routes: enrolment, list, removal, login |
| `PasskeyStore` | the passkeys of the application, as the routes find, list, write and remove them |
| `Webauthn` | the options the browser gives the authenticator, and the verification of what it returns |
| `WebauthnConfig` | relying party identifier, origin, timeout, challenge lifetime (see [installation.md](installation.md)) |
| `PasskeyChallenges` | the options asked with their challenge, the challenges waiting for their ceremony |
| `ChallengeCache` | the cache of the application the challenges wait in |

Everything crosses the wire in the JSON forms of the browser API (the types of `axum_webauthn::proto`, from
`webauthn-rs-core`), bytes in base64url. The browser side decodes them into the native options and sends back what the
authenticator returned in the same form: `@blackcube/aurelia-webauthn` does it for an Aurelia 2 application.

## What the application writes

The store of its passkeys, on its own table (`samples/passkey_store.rs` does it with sea-orm):

```rust
pub trait PasskeyStore: Send + Sync + 'static {
    type Passkey: Passkey;

    /// the passkey of this credential id, None when unknown — also the place to refuse a blocked owner
    fn get_passkey(&self, credential_id: &str) -> impl Future<Output = Option<Self::Passkey>> + Send;
    /// the passkeys of this owner
    fn owner_passkeys(&self, owner_id: &OwnerId) -> impl Future<Output = Vec<Self::Passkey>> + Send;
    /// writes the passkey of a verified enrolment; None refuses the enrolment
    fn create_passkey(
        &self,
        owner_id: &OwnerId,
        name: &str,
        user_handle: &str,
        registration: &RegistrationInfo,
    ) -> impl Future<Output = Option<Self::Passkey>> + Send;
    /// stores the new counter: the passkey as stored now; None refuses the login
    fn save_counter(&self, passkey: &Self::Passkey, counter: u32) -> impl Future<Output = Option<Self::Passkey>> + Send;
    /// removes the passkey; false when it was not removed
    fn delete_passkey(&self, passkey: &Self::Passkey) -> impl Future<Output = bool> + Send;
}
```

The ceremonies are built once, on the store and the challenges, and shared by the handlers:

```rust
let challenges = PasskeyChallenges::new(RedisChallengeCache::connect(&redis_url).await?, webauthn);
let ceremonies = Arc::new(PasskeyCeremonies::new(SamplePasskeyStore { db: db.clone() }, challenges));
```

`ceremonies.store()` and `ceremonies.challenges()` give them back.

## The routes

| Route (paths are the application's) | Method | Answer |
|---|---|---|
| `POST /account/passkeys/challenge` (signed in) | `enrol_options(user_id, &user_handle, &user_name, &user_display_name, &headers)` | the creation options, `None` when they cannot be issued |
| `POST /account/passkeys` (signed in) | `enrol(user_id, &body, &headers)`, `body: EnrolmentBody` | the stored passkey, `None` when refused |
| `GET /account/passkeys` (signed in) | `passkeys(user_id)` | the passkeys of the owner |
| `DELETE /account/passkeys/{id}` (signed in) | `remove(user_id, &id)` | `true` when removed, `false` when unknown or of another owner |
| `POST /auth/passkeys/challenge` | `login_options(&headers)` | the request options, `None` when they cannot be issued |
| `POST /auth/passkeys/token` | `verify(&body, &headers)`, `body: LoginBody`, or the login middleware | the passkey that signed, `None` when refused |

A handler of the application, here the enrolment:

```rust
use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum_webauthn::{EnrolmentBody, PasskeyCeremonies};

type Ceremonies = Arc<PasskeyCeremonies<SamplePasskeyStore, RedisChallengeCache>>;

async fn create(
    State(ceremonies): State<Ceremonies>,
    Extension(user): Extension<User>,
    headers: HeaderMap,
    Json(body): Json<EnrolmentBody>,
) -> StatusCode {
    match ceremonies.enrol(user.id, &body, &headers).await {
        Some(_) => StatusCode::CREATED,
        None => StatusCode::UNPROCESSABLE_ENTITY,
    }
}
```

The owner (`user.id` here) is the one of the session or the token of the application, never a value of the body. It
is anything that turns into an `OwnerId`: a number (`i64`) or a text (a uuid). The body is read by the application
(`Json<EnrolmentBody>`, `Json<LoginBody>`): axum refuses a body of another shape before the handler runs.

## Enrolment

`enrol_options()` lists the passkeys of the owner (`owner_passkeys()`), draws a challenge kept with the owner and the
user handle, and answers the creation options. The keys already enrolled are excluded: an authenticator that holds one
refuses to create a second.

The user handle is the identifier the authenticator keeps for this user, in base64url. It must not reveal anything
about the user; an internal id does:

```rust
let user_handle = URL_SAFE_NO_PAD.encode(user_id.to_string());
```

`enrol()` reads the body `{challenge, name, credential}` (`name` may be left out: `""`) and:

1. takes the challenge from the cache (`ChallengePurpose::Enrol`): it serves once;
2. refuses a challenge issued for another owner;
3. verifies the registration against the state kept with the challenge;
4. has the store write the passkey (`create_passkey()`): the owner, the name of the body, the user handle of the
   challenge, and the columns of `RegistrationInfo` — credential id, public key, counter, transports, type,
   attestation format, AAGUID.

`RegistrationInfo` gives the columns as `blackcube/webauthn` stores them: the public key as the authenticator wrote it
(COSE, base64url), the AAGUID read in the attestation, `None` for the AAGUID made of zeros of an authenticator that does
not tell its model.

## List and removal

`passkeys()` answers the passkeys the store lists for the owner. `remove()` checks the owner before deleting
(`Passkey::owner_id()`): the id of a passkey is not a secret.

## Login

`login_options()` draws a challenge without owner and answers the request options. No key is announced: the
authenticator offers the ones it holds for this domain, and naming them would tell a stranger which accounts exist.

`verify()` reads the body `{challenge, credential}` and:

1. takes the challenge from the cache (`ChallengePurpose::Login`): it serves once;
2. finds the passkey by the credential id (`get_passkey()`), and refuses it when unknown or inactive;
3. verifies the signature against the public key and the counter of the passkey;
4. has the store save the new counter (`save_counter()`), and answers the passkey as stored now.

The handler that signs in can call `verify()` itself, or sit behind the login middleware, which calls it: see
[guard.md](guard.md).

## What the options ask

| | Value |
|---|---|
| algorithms | ES256 (-7), RS256 (-257), in this order (`ALGORITHMS`) |
| user verification | required: the authenticator asks for the PIN, the fingerprint or the face |
| resident key | required: the key is discoverable, a login needs no user name |
| attestation | none: the hardware is not judged, the key is recognised |
| extensions | `credProps` at enrolment |
| relying party name | the relying party identifier, as `blackcube/webauthn` answers it |

EdDSA (-8), the first algorithm of the other ports, is not offered: `webauthn-rs-core` does not verify its signatures.
A passkey enrolled as EdDSA by a Yii3 or a NestJS application on the same table does not sign in here.

## The building blocks

The ceremonies are built on two types the application can also call directly (`ceremonies.challenges()`,
`ceremonies.challenges().webauthn()`).

`webauthn-rs-core` draws the challenge itself, with the options, and gives the state that verifies the answer. So the
options are asked from `PasskeyChallenges`, which keeps the challenge and its state in the cache for `challenge_ttl`
seconds, under `webauthn_challenge_<purpose>_<sha256 of the challenge>` — the key of `blackcube/webauthn`:

```rust
use axum_webauthn::ChallengePurpose;

let creation_options = challenges.creation_options(user_id, &user_handle, &user_name, &display_name, &enrolled, &headers).await;   // the owner and the user handle are kept with it
let request_options = challenges.request_options(&headers).await;                                                                    // login: no owner yet

let pending_challenge = challenges.take(&body.challenge, ChallengePurpose::Enrol).await;
```

`take()` removes the challenge and answers a `PendingChallenge` (`user_id()`, `user_handle()`, `registration_state()`,
`authentication_state()`), or `None` when the challenge is unknown, expired, already taken, or issued for the other
purpose. A challenge serves once, whether the ceremony is verified or not. The options answer `None` when they cannot
be built or the challenge cannot be kept. `enrolled` is a list of `EnrolledCredential`, `EnrolledCredential::from(&passkey)`
for a stored passkey.

| `Webauthn` | |
|---|---|
| `creation_options(user_handle, user_name, user_display_name, enrolled_credentials, headers)` | the creation options and the state that verifies their answer |
| `request_options(headers)` | the request options and their state |
| `verify_registration(credential, state, headers)` | the columns of the new key (`RegistrationInfo`), `None` when refused |
| `verify_authentication(credential, state, credential_record, headers)` | the result with the new counter, `None` when refused |
| `create_credential_record(credential_id, credential_public_key, counter, transports)` | the key of a stored passkey, from its columns |

## What is refused

The ceremonies answer `None` (or `false` for `remove()`) and log the reason as a warning:

| Ceremony | Refused |
|---|---|
| enrolment | a challenge unknown, expired or already taken, a challenge issued for another owner, another origin, another relying party identifier, an EdDSA key |
| removal | an unknown passkey, a passkey of another owner |
| login | a challenge unknown, expired or already taken, an unknown or inactive passkey, another origin, an altered signature, a counter not above the stored one, an EdDSA key |

The answer of the other ceremony (a login posted as an enrolment, an enrolment posted as a login) does not parse as
`EnrolmentBody` or `LoginBody`: it is refused before the ceremony, with the bodies of another shape.

A counter at 0 on both sides is not checked (`webauthn-rs-core`, `authenticate_credential`): many authenticators
never count. The table keeps no backup flags (nor do the ones of the other ports): the stored key takes those of the
answer, so a synchronised passkey signs in as it does elsewhere. A passkey the store does not write, or a counter it
does not save, is logged as an error and refused.
