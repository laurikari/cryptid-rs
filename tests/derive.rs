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
fn derived_ids_work_with_strings_uuids_and_serde() {
    Config::set_thread_local(Config::new(&[7; 32]));
    let id: UserId = 42u64.into();
    let text = id.to_string();
    assert_eq!(UserId::PREFIX, "user");
    assert_eq!(text, Field::<UserId>::from(42).to_string());
    assert!(text.starts_with("user_"));
    assert_eq!(text.parse::<UserId>().unwrap(), id);
    assert!(text.parse::<TeamId>().is_err());
    let json = serde_json::to_string(&id).unwrap();
    assert_eq!(json, format!(r#""{text}""#));
    assert_eq!(serde_json::from_str::<UserId>(&json).unwrap(), id);
    let uuid = UserId::from(42).encode_uuid();
    assert_eq!(UserId::decode_uuid(uuid).unwrap(), id);
    assert_eq!(u64::from(id), 42);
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
