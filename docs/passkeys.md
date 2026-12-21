# Passkeys

The passkeys are the application's: its table, its model, its owner column. The crate reads them through one trait,
`Passkey`, and finds, lists, writes and removes them through the store of the application, `PasskeyStore`.

## The trait

```rust
pub trait Passkey: Clone + Send + Sync + 'static {
    fn id(&self) -> &str;                     // the credential identifier, base64url
    fn owner_id(&self) -> OwnerId;            // read from the owner column of the application
    fn name(&self) -> &str;                   // the name the user gave the key
    fn credential_public_key(&self) -> &str;  // the COSE key, base64url
    fn counter(&self) -> u32;
    fn transports(&self) -> &str;             // joined by ','
    fn is_active(&self) -> bool;              // false refuses the login
    fn transport_list(&self) -> Vec<String>;  // given: transports() split, '' giving none
}
```

`owner_id()` is what a removal compares with the signed-in user. The other columns are not in the trait: the
ceremonies never read them, the store of the application writes them (`PasskeyStore::create_passkey`, see
[ceremonies.md](ceremonies.md)).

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
`credential_type`, the dates set in `before_save` in UTC (both on insert, `dateUpdate` on update), and `Passkey`
implemented on its `Model`, the owner as `OwnerId::Number(user_id)`. `bit(1)` is read and written as `bool`.

`samples/passkey_store.rs`: `SamplePasskeyStore { db }`, the `PasskeyStore` of the sample model — `get_passkey()` by
primary key, `owner_passkeys()` by `userId`, `create_passkey()` inserts the row (`active` true), `save_counter()`
updates the counter, `delete_passkey()` deletes the row. The owner is a number there: an owner given as a text owns
none of its passkeys.

## Reading and removing

The ceremonies list and remove by owner (`passkeys()`, `remove()`, see [ceremonies.md](ceremonies.md)). The model
answers the same queries:

```rust
let passkeys = PasskeyEntity::find().filter(PasskeyColumn::UserId.eq(user_id)).all(&db).await?;
let passkey = PasskeyEntity::find_by_id(credential_id).one(&db).await?;   // None when unknown
```

`remove()` checks the owner before deleting, the id of a passkey is not a secret, and compares the `OwnerId` as it is:
give the owner with the type of the model, the sample answers `OwnerId::Number` where a JWT claim is often a text.

Setting `active` to `false` refuses the login of a passkey and keeps its row; deleting it does too. Removed from the
table, the key stays in the authenticator, but it signs nothing in any more.
