# Installation

## Cargo

```toml
[dependencies]
axum-webauthn = "1.0"
# the command line webauthn:refreshDevices
axum-webauthn = { version = "1.0", features = ["command"] }
```

Depends on `webauthn-rs-core` (the verification) and `axum` `0.8` (the middleware). The feature `command` adds `clap`
`4`. No database and no cache: the application gives them through traits.

## The configuration

`Webauthn` holds the configuration; `PasskeyChallenges` holds `Webauthn` and the cache; `PasskeyCeremonies` holds the
challenges and the store of the application. They are built once, and the ceremonies are shared by the handlers
(`Arc`):

```rust
use std::sync::Arc;
use axum_webauthn::{PasskeyCeremonies, PasskeyChallenges, Webauthn, WebauthnConfig};

let webauthn = Webauthn::new(WebauthnConfig {
    rp_id: Some("example.com".to_string()),
    origin: Some("https://example.com".to_string()),
    ..WebauthnConfig::default()
});
let challenges = PasskeyChallenges::new(RedisChallengeCache::connect("redis://127.0.0.1:6379").await?, webauthn);
let ceremonies = Arc::new(PasskeyCeremonies::new(SamplePasskeyStore { db: db.clone() }, challenges));
```

| Field | Default | Role |
|---|---|---|
| `rp_id` | the host of the request (`Host`, without port), else `localhost` | the relying party identifier: a passkey only works on this domain and its subdomains |
| `origin` | `https://` and the host of the request, else `https://<rp_id>` | compared with the origin the browser signed |
| `timeout` | `60000` (`DEFAULT_TIMEOUT`) | the time the authenticator leaves to the user, in milliseconds |
| `challenge_ttl` | `120` (`DEFAULT_CHALLENGE_TTL`) | how long an issued challenge waits for its ceremony, in seconds |

axum does not tell the scheme of a request: behind a proxy, or on plain http, set `rp_id` and `origin`. The challenge
length is not a setting: `webauthn-rs-core` draws 32 bytes, the default of the other ports.

## The cache

`PasskeyChallenges` keeps the challenges in a `ChallengeCache` of the application: `set` with a lifetime, `get`,
`delete`. A challenge is issued by one request and taken by the next one: the store must outlive the request and be
shared by the instances of the application. A map in the memory of the process loses the challenge at a restart, and
does not find it when the next request reaches another instance. `samples/redis_challenge_cache.rs` implements it on
Redis (`redis` `1.8`, `ConnectionManager`).

## The samples

The crate creates no table and declares no model. `samples/` holds what to copy:

| File | Copy to | Change |
|---|---|---|
| `samples/passkeys.sql` | the migrations of the application | the owner column (`userId bigint` here), its foreign key towards the users table |
| `samples/passkey-devices.sql` | the migrations of the application | nothing |
| `samples/passkey.rs` | the entities of the application (sea-orm `2`) | the owner column, see [passkeys.md](passkeys.md) |
| `samples/passkey_store.rs` | the application | the owner column, see [ceremonies.md](ceremonies.md) |
| `samples/passkey_device.rs` | the entities of the application | nothing, see [devices.md](devices.md) |
| `samples/redis_challenge_cache.rs` | the application | another store if Redis is not there |

The tables are the ones the migrations of `blackcube/webauthn` create on MySQL: a Yii3, a NestJS and an axum
application read the same rows.

## Tests

```bash
cargo test --all-features
```

The tests need, in a `.env` at the root (not committed, see `.env.example`):

| What | Where |
|---|---|
| a MySQL test database | `DB_URL` (`mysql://login:password@host:port/databaseName`); the tables `passkeys` and `passkeyDevices` are dropped and created again from the samples at each run |
| a Redis | `REDIS_URL` (`redis://127.0.0.1:6379`) |

The tests of one file share the sample tables: they take a lock (`tests/support/mod.rs`) and run one at a time.

| Reference | Cases |
|---|---|
| `tests/support/reference-ceremonies.data.json` | the ceremonies of `blackcube/webauthn` (`tests/Support/ReferenceCeremonies.php`), exported as JSON: an enrolment then a login for ES256, RS256 and EdDSA, captured with the virtual authenticator of Chromium, with the refusals of the reference: another challenge, another origin, another rpId at enrolment; another challenge, another origin, an altered signature, a counter already seen at login |
| `external-data/combined_aaguid.json` | the registry the refresh imports: 321 models, 636 icons |

`webauthn-rs-core` draws its challenges: a test puts the challenge of a reference ceremony in a state it drew, as the
cache would have held it when the ceremony was captured. A reference ceremony is a measurement: it is never edited to
make a test pass. A red test means the Rust no longer agrees with the reference.
