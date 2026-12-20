#![cfg(feature = "derive")]

use cryptid_rs::{self as ids, Config, CryptidField, Field, TypeMarker};

#[derive(CryptidField, Debug, PartialEq)]
#[cryptid(prefix = "user")]
struct UserId(Field<Self>);

#[derive(ids::CryptidField, Debug)]
#[cryptid(prefix = r"org.team", crate = "ids")]
struct TeamId(ids::Field<Self>);

#[test]
fn derived_ids_accept_integer_literals_and_database_keys() {
    assert_eq!(UserId::from(42), UserId::from(42_u64));
    assert_eq!(UserId::from(-1_i64), UserId::from(u64::MAX));
    assert_eq!(i64::from(TeamId::from(i64::MIN)), i64::MIN);
}

#[test]
fn derived_ids_round_trip_0_2_1_encodings() {
    Config::set_thread_local(Config::new(&[7; 32]));
    assert_eq!(UserId::PREFIX, "user");
    // Generated with v0.2.1, including both sides of the first width change.
    for (key, text) in [
        (42, "user_S89iITw1zxI"),
        (u64::from(u32::MAX), "user_PnxTzodRh88"),
        (1 << 32, "user_1xLoT19w4y9Z3"),
        (u64::MAX, "user_28VEVb8Em8843YRa3"),
    ] {
        let id = UserId::from(key);
        assert_eq!(id.to_string(), text);
        assert_eq!(Field::<UserId>::from(key).to_string(), text);
        assert_eq!(text.parse::<UserId>().unwrap(), id);
        assert!(text.parse::<TeamId>().is_err());
        let json = format!(r#""{text}""#);
        assert_eq!(serde_json::to_string(&id).unwrap(), json);
        assert_eq!(serde_json::from_str::<UserId>(&json).unwrap(), id);
        assert_eq!(u64::from(id), key);
    }
    let uuid = "3eddbe02-8899-fe18-85d9-b34e54e853b7".parse().unwrap();
    assert_eq!(UserId::from(42).encode_uuid(), uuid);
    assert_eq!(UserId::decode_uuid(uuid).unwrap(), UserId::from(42));
    Config::clear_thread_local();
}

#[cfg(feature = "sqlx")]
#[test]
fn derived_ids_support_postgres() {
    use sqlx::{Decode, Encode, Postgres, Type};
    fn check<T: Type<Postgres> + for<'r> Decode<'r, Postgres> + for<'q> Encode<'q, Postgres>>() {}
    check::<UserId>();
    assert_eq!(UserId::type_info(), <i64 as Type<Postgres>>::type_info());
}
