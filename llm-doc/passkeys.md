# axum-webauthn — Passkeys

## Passkey

`trait Passkey: Clone + Send + Sync + 'static` (`src/passkey.rs:6-30`) — what the login reads; the application implements it on its own model.

| Member | Note |
|---|---|
| `id() -> &str` | the credential identifier, base64url, primary key |
| `credential_public_key() -> &str` | the COSE key, base64url |
| `counter() -> u32` | the last signature counter |
| `transports() -> &str` | joined by `,`, `''` when unknown |
| `is_active() -> bool` | `false` refuses the login |
| `transport_list() -> Vec<String>` | given: `transports()` split on `,`, empty parts dropped (`:23-29`) |

The owner, name, type, attestation type, AAGUID, user handle and dates are not in the trait: the crate never reads them.

## Sample model (samples/passkey.rs)

sea-orm 2: `#[sea_orm::model]`, `DeriveEntityModel`, `table_name = "passkeys"`, `rename_all = "camelCase"` (`:8-11`); fields `id: String` (primary key, `auto_increment = false`), `name`, `user_id: i64`, `credential_type` (`column_name = "type"`), `attestation_type`, `aaguid: Option<String>`, `credential_public_key` (`Text`), `user_handle`, `counter: i32`, `transports`, `active: bool`, `date_create: DateTime`, `date_update: Option<DateTime>`. `ActiveModelBehavior::before_save` sets `date_create` on insert and `date_update` on every save (`:35-51`). `impl Passkey for Model` (`:53-73`), `counter` converted with `u32::try_from` (0 when negative).

Measured on MySQL (`tests/passkey.rs`): `active bit(1)` is written as `1` and read back as `true`; `date_create` is set; the rows written are the ones `blackcube/webauthn` writes for the same reference keys (owner 42, counter 1, transports `internal`, AAGUID `01020304-0506-0708-0102-030405060708`).

## Sample table (samples/passkeys.sql)

The DDL the migration of `blackcube/webauthn` produces on MySQL — the same file as `@blackcube/nestjs-webauthn`:

| Column | Definition |
|---|---|
| `id` | `varchar(255) NOT NULL`, `PRIMARY KEY` |
| `name` | `varchar(255) NOT NULL` |
| `userId` | `bigint NOT NULL` — the owner, no foreign key in the sample |
| `type`, `attestationType` | `varchar(255) NOT NULL` |
| `aaguid` | `varchar(36) DEFAULT NULL`, no foreign key |
| `credentialPublicKey` | `text NOT NULL` |
| `userHandle` | `varchar(255) NOT NULL` |
| `counter` | `int NOT NULL DEFAULT 0` |
| `transports` | `varchar(255) NOT NULL DEFAULT ''` |
| `active` | `bit(1) NOT NULL DEFAULT b'1'` |
| `dateCreate` / `dateUpdate` | `datetime NOT NULL` / `datetime DEFAULT NULL` |

Indexes `passkeys__userId_idx`, `passkeys__userHandle_idx`, `passkeys__aaguid_idx`. Not played by the crate.

## Rules for the application

- Remove a passkey only after its owner equals the signed-in user: the id is not a secret.
- `active = false` refuses the login (`src/guard.rs:132`, `:156`); deleting the row does too.
- Columns hold base64url without padding, as the JSON contract; `transports` joined by `,`.
- A passkey enrolled as EdDSA by another port is stored the same way, but does not sign in here.
