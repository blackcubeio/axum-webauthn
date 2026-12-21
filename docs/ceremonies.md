# The ceremonies

| Type | Role |
|---|---|
| `Webauthn` | the options the browser gives the authenticator, and the verification of what it returns |
| `WebauthnConfig` | relying party identifier, origin, timeout, challenge lifetime (see [installation.md](installation.md)) |
| `PasskeyChallenges` | the options asked with their challenge, the challenges waiting for their ceremony |
| `ChallengeCache` | the cache of the application the challenges wait in |

Everything crosses the wire in the JSON forms of the browser API (the types of `axum_webauthn::proto`, from
`webauthn-rs-core`), bytes in base64url. The browser side decodes them into the native options and sends back what the
authenticator returned in the same form: `@blackcube/aurelia-webauthn` does it for an Aurelia 2 application.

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

## The challenges

`webauthn-rs-core` draws the challenge itself, with the options, and gives the state that verifies the answer. So the
options are asked from `PasskeyChallenges`, which keeps the challenge and its state in the cache for `challenge_ttl`
seconds, under `webauthn_challenge_<purpose>_<sha256 of the challenge>` — the key of `blackcube/webauthn`:

```rust
use axum_webauthn::ChallengePurpose;

let creation_options = challenges.creation_options(user_id, &user_handle, &user_name, &display_name, &enrolled, &headers).await;   // enrolment: the owner is kept with it
let request_options = challenges.request_options(&headers).await;                                                                    // login: no owner yet

let pending_challenge = challenges.take(&body.challenge, ChallengePurpose::Enrol).await;
```

`take()` removes the challenge and answers a `PendingChallenge` (`user_id()`, `registration_state()`,
`authentication_state()`), or `None` when the challenge is unknown, expired, already taken, or issued for the other
purpose. A challenge serves once, whether the ceremony is verified or not. The options answer `None` when they cannot
be built or the challenge cannot be kept.

## Enrolment

The user is signed in: the application knows its id. The user handle is the identifier the authenticator keeps for
this user, in base64url; it must not reveal anything about the user, an internal id does.

```rust
// 1. the browser asks for the options
let user_handle = URL_SAFE_NO_PAD.encode(user_id.to_string());
let enrolled = PasskeyEntity::find()
    .filter(PasskeyColumn::UserId.eq(user_id))
    .all(&db)
    .await?
    .iter()
    .map(|passkey| EnrolledCredential {
        id: passkey.id.clone(),
        transports: passkey.transport_list(),
    })
    .collect::<Vec<_>>();
let creation_options = challenges
    .creation_options(user_id, &user_handle, &user_name, &display_name, &enrolled, &headers)
    .await;
```

The keys already enrolled are excluded: an authenticator that holds one refuses to create a second.

```rust
// 2. the browser posts {challenge, name, credential}
let registration_info = match challenges.take(&body.challenge, ChallengePurpose::Enrol).await {
    Some(pending) if pending.user_id() == Some(&OwnerId::Number(user_id)) => pending
        .registration_state()
        .and_then(|state| challenges.webauthn().verify_registration(&body.credential, state, &headers)),
    _ => None,
};

if let Some(info) = registration_info {
    passkey::ActiveModel {
        id: Set(info.id),
        name: Set(body.name),
        user_id: Set(user_id),
        credential_type: Set(info.credential_type),
        attestation_type: Set(info.attestation_type),
        aaguid: Set(info.aaguid),
        credential_public_key: Set(info.credential_public_key),
        user_handle: Set(user_handle),
        counter: Set(info.counter as i32),
        transports: Set(info.transports.join(",")),
        active: Set(true),
        ..passkey::ActiveModel::new()
    }
    .insert(&db)
    .await?;
}
```

A challenge taken for another user is refused like an unknown one. `RegistrationInfo` gives the columns as
`blackcube/webauthn` stores them: the public key as the authenticator wrote it (COSE, base64url), the AAGUID read in
the attestation, `None` for the AAGUID made of zeros of an authenticator that does not tell its model.

## Login

```rust
// 1. the browser asks for the options
let request_options = challenges.request_options(&headers).await;
```

No key is announced: the authenticator offers the ones it holds for this domain, and naming them would tell a stranger
which accounts exist.

```rust
// 2. the browser posts {challenge, credential}
```

The verification is the job of the login middleware: see [guard.md](guard.md). Without it, the steps are
`take(challenge, ChallengePurpose::Login)`, the passkey found by `credential.id`, `create_credential_record()` from its
columns, `verify_authentication()` with the state of the challenge, then the new counter saved.

## What is refused

`verify_registration()` and `verify_authentication()` answer `None` and log the reason as a warning:

| Ceremony | Refused |
|---|---|
| enrolment | another challenge, another origin, another relying party identifier, a login posted in its place, an EdDSA key |
| login | another challenge, another origin, an altered signature, a counter not above the stored one, an enrolment posted in its place |

A counter at 0 on both sides is not checked (`webauthn-rs-core`, `authenticate_credential`): many authenticators
never count. The table keeps no backup flags (nor do the ones of the other ports): the stored key takes those of the
answer, so a synchronised passkey signs in as it does elsewhere.
