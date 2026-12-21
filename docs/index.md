# Documentation — axum-webauthn

A passkey is a key pair kept by an authenticator (the phone, the computer, a security key). At enrolment, the
authenticator creates the pair and gives the public key to the server; at login, it signs a challenge drawn by the
server, and the server checks the signature with the public key it kept. No password crosses the wire.

This crate is what an axum application adds to offer passkeys: the code of the passkey routes (enrolment, list,
removal, login), the challenges, a login middleware, and the catalogue of authenticator models. The application keeps
the rest: its routes and handlers, its users, its tables, how it signs a user in. It is the Rust port of
`blackcube/webauthn`: the same JSON contract, the same tables, the same rows.

## What this crate gives you

```
  browser                                          handler of the application → PasskeyCeremonies
  enrolment (signed-in user)
    asks for options                     →  enrol_options(user_id, user_handle, …)   → creation options (JSON)
    navigator.credentials.create()
    posts {challenge, name, credential}  →  enrol(user_id, body)                     → a passkey saved
  list, removal (signed-in user)         →  passkeys(user_id), remove(user_id, id)
  login
    asks for options                     →  login_options()                          → request options (JSON)
    navigator.credentials.get()
    posts {challenge, credential}        →  verify(body), or passkey_guard            → the passkey, counter saved
                                            → session or token of the application
```

## Contents

| File | Topic |
|---|---|
| [installation.md](installation.md) | Install, the configuration, the cache, the samples, the tests |
| [ceremonies.md](ceremonies.md) | `PasskeyCeremonies` and `PasskeyStore`, the routes; `Webauthn`, `WebauthnConfig`, `PasskeyChallenges` beneath |
| [passkeys.md](passkeys.md) | The trait `Passkey`, the sample table and model |
| [guard.md](guard.md) | `passkey_guard`: the login on the route that signs in, what the application writes |
| [devices.md](devices.md) | `PasskeyDevicesRefresh`, the command `webauthn:refreshDevices`, showing the model of a passkey |

## When to use what

| You want to… | Use |
|---|---|
| Let a signed-in user add a passkey | `enrol_options()`, then `enrol()`, of your `PasskeyCeremonies` |
| Let a user sign in with a passkey | `login_options()`, then `verify()` or `passkey_guard` on your handler |
| List or remove the passkeys of a user | `passkeys(user_id)`, `remove(user_id, id)` |
| Show the model of an authenticator | `webauthn:refreshDevices <path>` once, then your `passkeyDevices` row of `aaguid` |
| Change a step | implement the traits your way; every step of the crate is a public function you can call on its own |

## Conventions

- **The crate writes the routes, the application routes them.** The crate declares no route and no handler: each
  handler of the application calls the method of its route and answers what it wants; the paths in these pages are
  examples.
- **The application stores, through traits.** `ChallengeCache`, `Passkey`, `PasskeyStore`, `PasskeyDevices`: the
  crate depends on no database and no cache; the samples use sea-orm and Redis.
- **Bytes travel in base64url**, without padding: challenges, credential ids, public keys, user handles. These are also
  the values stored in the table.
- **The challenge is the server's copy.** `webauthn-rs-core` draws it with the options; it waits in the cache with the
  state that verifies the answer, and is removed at its first presentation, verified or not.
- **`None` is "refused".** `enrol()`, `verify()`, the verifications and `take()` answer `None` (`remove()` answers
  `false`), never panic for a wrong ceremony; the reason goes to the log (`tracing`).
- **Same answers as the reference.** The tests replay the ceremonies `blackcube/webauthn` is tested on, captured with
  Chromium: what it accepts is accepted, what it refuses is refused — EdDSA aside, which `webauthn-rs-core` does not
  verify.
