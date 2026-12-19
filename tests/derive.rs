#![cfg(feature = "derive")]

use cryptid_rs::{Config, CryptidField, Field};

#[derive(CryptidField, Debug, PartialEq)]
#[cryptid(prefix = "user")]
struct UserId(Field<UserIdMarker>);

#[derive(CryptidField, Debug)]
#[cryptid(prefix = r"org.team")]
struct TeamId(Field<TeamIdMarker>);

#[test]
fn derived_ids_work_with_strings_uuids_and_serde() {
    Config::set_thread_local(Config::new(&[7; 32]));
    let id: UserId = 42u64.into();
    let text = id.to_string();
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

#[cfg(feature = "utoipa")]
#[test]
fn schema_matches_prefix() {
    use utoipa::{PartialSchema, ToSchema};
    assert_eq!(TeamId::name(), "TeamId");
    let schema = serde_json::to_value(TeamId::schema()).unwrap();
    assert_eq!(schema["type"], "string");
    assert_eq!(schema["pattern"], r"^org\.team_[0-9A-Za-z]+$");
}
