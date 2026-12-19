#![cfg(feature = "postgres-types")]

use bytes::BytesMut;
use cryptid_rs::{Field, TypeMarker};
use postgres_types::{FromSql, IsNull, ToSql, Type};

fn check_bigint<T: From<u64> + Into<u64> + ToSql + for<'a> FromSql<'a>>() {
    assert!(<T as FromSql>::accepts(&Type::INT8));
    assert!(!<T as FromSql>::accepts(&Type::INT4));
    assert!(
        T::from(1)
            .to_sql_checked(&Type::INT4, &mut BytesMut::new())
            .is_err()
    );
    for raw in [0, 123, i64::MAX as u64, 1 << 63, u64::MAX] {
        let mut bytes = BytesMut::new();
        let null = T::from(raw)
            .to_sql_checked(&Type::INT8, &mut bytes)
            .unwrap();
        assert!(matches!(null, IsNull::No));
        assert_eq!(&bytes[..], &raw.to_be_bytes());
        assert_eq!(T::from_sql(&Type::INT8, &bytes).unwrap().into(), raw);
    }
}

#[test]
fn field_uses_raw_bigint() {
    #[derive(Debug)]
    struct User;
    impl TypeMarker for User {
        fn name() -> &'static str {
            "user"
        }
    }
    check_bigint::<Field<User>>();
}

#[cfg(feature = "derive")]
#[test]
fn derived_id_uses_raw_bigint() {
    #[derive(Debug, cryptid_rs::CryptidField)]
    #[cryptid(prefix = "user")]
    struct UserId(Field<UserIdMarker>);
    check_bigint::<UserId>();
}
