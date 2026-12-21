# Passkeys

The passkeys are the application's: its table, its model, its owner column. The crate reads them through one trait.

## The trait

```rust
pub trait Passkey: Clone + Send + Sync + 'static {
    fn id(&self) -> &str;                     // the credential identifier, base64url
    fn credential_public_key(&self) -> &str;  // the COSE key, base64url
    fn counter(&self) -> u32;
    fn transports(&self) -> &str;             // joined by ','
    fn is_active(&self) -> bool;              // false refuses the login
    fn transport_list(&self) -> Vec<String>;  // given: transports() split, '' giving none
}
```

The owner and the other columns are not in the trait: the crate never reads them. The handler of the application
reads them on its own model.

## The sample table

`samples/passkeys.sql`, the table the migration of `blackcube/webauthn` creates on MySQL:

| Column | Type | Content |
|---|---|---|
| `id` | `varchar(255)`, primary key | the credential identifier, base64url |
| `name` | `varchar(255)` | the name the user gave |
| `userId` | `bigint` | the owner — the application's column, no foreign key in the sample |
| `type` | `varchar(255)` | `public-key` |
| `attestationType` | `varchar(255)` | the attestation format, `none` |
| `aaguid` | `varchar(36)`, null | the model of the authenticator, no foreign key |
| `credentialPublicKey` | `text` | the COSE key, base64url |
| `userHandle` | `varchar(255)` | the user handle given at enrolment |
| `counter` | `int`, default 0 | the last signature counter |
| `transports` | `varchar(255)`, default `''` | the transports, joined by `,` |
| `active` | `bit(1)`, default 1 | `0` refuses the login |
| `dateCreate`, `dateUpdate` | `datetime` | set by the model |

The owner column is the application's: `administratorId`, a uuid in a `char(36)`… with its foreign key towards the
users table.

## The sample model

`samples/passkey.rs`: a sea-orm `2` entity (`#[sea_orm::model]`, `rename_all = "camelCase"`), `type` mapped on
`credential_type`, the dates set in `before_save` (both on insert, `dateUpdate` on update), and `Passkey` implemented on
its `Model`. `bit(1)` is read and written as `bool`.

Listing and removing are the application's queries:

```rust
let passkeys = PasskeyEntity::find().filter(PasskeyColumn::UserId.eq(user_id)).all(&db).await?;

// remove: only a passkey of the signed-in user, its id is not a secret
if let Some(passkey) = PasskeyEntity::find_by_id(id).one(&db).await?.filter(|passkey| passkey.user_id == user_id) {
    passkey.delete(&db).await?;
}
```

Setting `active` to `false` refuses the login of a passkey and keeps its row; deleting it does too.
