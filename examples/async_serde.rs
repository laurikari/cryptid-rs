//! Read a development ID before starting an async tool with a separate test key.
//! Run with `cargo run --example async_serde --features derive`.

use cryptid_rs::{Config, CryptidField, Field};
use tokio::sync::oneshot;

#[derive(CryptidField, Debug, PartialEq)]
#[cryptid(prefix = "user")]
struct UserId(Field<Self>);

fn round_trip(json: &str) -> serde_json::Result<UserId> {
    let id = serde_json::from_str::<UserId>(json)?;
    assert_eq!(serde_json::to_string(&id)?, json);
    Ok(id)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Sample keys and a JSON value from the development configuration.
    let dev = Config::try_new(&[7; 32])?;
    let test = Config::try_new(&[8; 32])?;
    let dev_json = r#""user_VTa3YCz2u3C""#;

    // The override stays on this dedicated thread and ends when it exits.
    let (send, receive) = oneshot::channel();
    std::thread::spawn(move || {
        Config::set_thread_local(dev);
        let _ = send.send(round_trip(dev_json));
    });
    let id = receive.await??;
    assert_eq!(id, UserId::from(123));

    // The ID holds the number. Serde looks up the key each time.
    Config::set_global(test)?;
    let test_json = serde_json::to_string(&id)?;
    assert_ne!(test_json, dev_json);
    assert_eq!(round_trip(&test_json)?, id);
    assert!(serde_json::from_str::<UserId>(dev_json).is_err());
    Ok(())
}
