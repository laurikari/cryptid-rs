//! Separate passkey user handles from public IDs for one WebAuthn relying party.
//! Run with `cargo run --example passkey_handles --features derive`.

use cryptid_rs::{Codec, Config, CryptidField, Field};
use uuid::Uuid;

#[derive(CryptidField, Debug, Clone, Copy, PartialEq)]
#[cryptid(prefix = "user")]
struct UserId(Field<Self>);

// Stand-in for a database row after backfill. None means no handle was ever issued.
struct Account {
    id: UserId,
    handle: Option<Uuid>,
}

impl Account {
    // Persist the first handle atomically before handing its bytes to WebAuthn.
    fn registration_handle(&mut self, passkeys: &Codec) -> Uuid {
        *self
            .handle
            .get_or_insert_with(|| passkeys.encode_uuid(self.id.into()))
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::new(&[7; 32]); // Original example key.
    let passkeys = Codec::new("user-uuid", &config);
    Config::set_global(config)?;

    // Values from 0.2.1. This application used the 16 raw UUID bytes as user.id.
    let link = "user_S89iITw1zxI";
    let enrolled: Uuid = "3eddbe02-8899-fe18-85d9-b34e54e853b7".parse()?;

    // Keep stored handles. If previously computed on demand, backfill them once
    // from the original UserId before switching registration to the new codec.
    let id = UserId::from(42);
    let mut existing = Account {
        id,
        handle: Some(id.encode_uuid()),
    };
    assert_eq!(existing.handle, Some(enrolled));
    assert_ne!(passkeys.encode_uuid(42), enrolled);

    // After switching, old links still work and adding a passkey reuses the handle.
    assert_eq!(link.parse::<UserId>()?, existing.id);
    assert_eq!(existing.id.to_string(), link);
    assert_eq!(
        existing.registration_handle(&passkeys).as_bytes(),
        enrolled.as_bytes()
    );

    // Only the first registration for an account uses the new codec.
    let mut newcomer = Account {
        id: UserId::from(43),
        handle: None,
    };
    let handle = newcomer.registration_handle(&passkeys);
    assert_eq!(handle, passkeys.encode_uuid(43));
    assert_eq!(newcomer.handle, Some(handle));
    assert_eq!(newcomer.registration_handle(&passkeys), handle);
    Ok(())
}
