use cryptid_rs::{Codec, Config, ConfigError, Error, Field, TypeMarker};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct User;

impl TypeMarker for User {
    fn name() -> &'static str {
        "user"
    }
}

type UserId = Field<User>;

// Keep the full process-wide lifecycle in one test so initialization cannot race.
#[test]
fn field_configuration() {
    let id: UserId = 123_u64.into();
    assert_eq!("user_123".parse::<UserId>(), Err(Error::NotConfigured));
    assert_eq!(
        UserId::decode_uuid(uuid::Uuid::nil()),
        Err(Error::NotConfigured)
    );
    assert!(serde_json::to_string(&id).is_err());
    assert!(serde_json::from_str::<UserId>(r#""user_123""#).is_err());

    let global = Config::new(&[1; 32]);
    let encoded = Codec::new("user", &global).encode(123);
    Config::set_global(global).unwrap();
    assert_eq!(id.to_string(), encoded);

    let local = Config::new(&[2; 32]);
    assert!(matches!(
        Config::set_global(local.clone()),
        Err(ConfigError::AlreadyConfigured)
    ));
    assert_eq!(id.to_string(), encoded);

    let local_encoded = Codec::new("user", &local).encode(123);
    Config::set_thread_local(local);
    assert_eq!(id.to_string(), local_encoded);
    assert_eq!(
        std::thread::spawn(move || id.to_string()).join().unwrap(),
        encoded
    );
    Config::clear_thread_local();
    assert_eq!(id.to_string(), encoded);

    let json = serde_json::to_string(&id).unwrap();
    assert_eq!(json, format!(r#""{encoded}""#));
    assert_eq!(serde_json::from_str::<UserId>(&json).unwrap(), id);
    assert_eq!(UserId::decode_uuid(id.encode_uuid()).unwrap(), id);
}
