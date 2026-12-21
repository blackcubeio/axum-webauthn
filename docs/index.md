# Documentation — axum-webauthn

A passkey is a key pair kept by an authenticator (the phone, the computer, a security key). At enrolment, the
authenticator creates the pair and gives the public key to the server; at login, it signs a challenge drawn by the
server, and the server checks the signature with the public key it kept. No password crosses the wire.

This crate is what an axum application adds to offer passkeys: the options of the two ceremonies and their
verification, the challenges, a login middleware, and the catalogue of authenticator models. The application keeps the
rest: its routes, its users, its tables, how it signs a user in. It is the Rust port of `blackcube/webauthn`: the same
JSON contract, the same tables, the same rows.

## What this crate gives you

```
  browser                                        axum application, with this crate
  enrolment (signed-in user)
    asks for options               →  creation_options(userId, …)                       → creation options (JSON)
    navigator.credentials.create()
    posts {challenge, credential}  →  take(challenge, Enrol), verify_registration()     → a passkey saved
  login
    asks for options               →  request_options()                                 → request options (JSON)
    navigator.credentials.get()
    posts {challenge, credential}  →  passkey_guard (verifies, saves the counter)
                                      → handler of the application, Extension<Passkey>  → session or token
```

## Contents

| File | Topic |
|---|---|
| [installation.md](installation.md) | Install, the configuration, the cache, the samples, the tests |
| [ceremonies.md](ceremonies.md) | `Webauthn`, `WebauthnConfig`, `PasskeyChallenges`: enrolment and login, step by step |
| [passkeys.md](passkeys.md) | The trait `Passkey`, the sample table and model |
| [guard.md](guard.md) | `passkey_guard` and `PasskeyLogin`: the login, what it refuses, what the application writes |
| [devices.md](devices.md) | `PasskeyDevicesRefresh`, the command `webauthn:refreshDevices`, showing the model of a passkey |

## When to use what

| You want to… | Use |
|---|---|
| Let a signed-in user add a passkey | `creation_options(user_id, …)`, then `take(challenge, Enrol)` + `verify_registration()` |
| Let a user sign in with a passkey | `request_options()`, then `passkey_guard` on your handler |
| List or remove the passkeys of a user | your model: the samples query `passkeys` by `userId` |
| Show the model of an authenticator | `webauthn:refreshDevices <path>` once, then your `passkeyDevices` row of `aaguid` |
| Change a step | implement the traits your way; every step of the crate is a public function you can call on its own |

## Conventions

- **The application routes, the crate verifies.** The crate declares no route; the paths in these pages are examples.
- **The application stores, through traits.** `ChallengeCache`, `Passkey`, `PasskeyLogin`, `PasskeyDevices`: the
  crate depends on no database and no cache; the samples use sea-orm and Redis.
- **Bytes travel in base64url**, without padding: challenges, credential ids, public keys, user handles. These are also
  the values stored in the table.
- **The challenge is the server's copy.** `webauthn-rs-core` draws it with the options; it waits in the cache with the
  state that verifies the answer, and is removed at its first presentation, verified or not.
- **`None` is "refused".** The verifications and `take()` answer `None`, never panic for a wrong ceremony; the reason
  goes to the log (`tracing`).
- **Same answers as the reference.** The tests replay the ceremonies `blackcube/webauthn` is tested on, captured with
  Chromium: what it accepts is accepted, what it refuses is refused — EdDSA aside, which `webauthn-rs-core` does not
  verify.
