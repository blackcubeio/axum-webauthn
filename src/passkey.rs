//! What the package reads of a stored passkey. The application keeps its passkeys in its own table, with its own
//! owner column, and implements this trait on its model (`samples/passkey.rs`, sea-orm).

use crate::challenges::OwnerId;

/// A STORED PASSKEY, as the ceremonies read it — the `PasskeyInterface` of `blackcube/webauthn`, reduced to what the
/// package reads; the store of the application writes it ([`crate::PasskeyStore`]).
pub trait Passkey: Clone + Send + Sync + 'static {
    /// The credential identifier, base64url: the primary key.
    fn id(&self) -> &str;

    /// The owner, read from the owner column of the application: a removal compares it with the signed-in user.
    fn owner_id(&self) -> OwnerId;

    /// The name the user gave the key.
    fn name(&self) -> &str;

    /// The public key as the authenticator gave it (COSE), base64url.
    fn credential_public_key(&self) -> &str;

    /// The last signature counter seen.
    fn counter(&self) -> u32;

    /// The transports, joined by `,` (`''` when unknown).
    fn transports(&self) -> &str;

    /// `false` refuses the login.
    fn is_active(&self) -> bool;

    /// The transports as a list, `''` giving none.
    fn transport_list(&self) -> Vec<String> {
        self.transports()
            .split(',')
            .filter(|transport| transport.is_empty() == false)
            .map(str::to_string)
            .collect()
    }
}
