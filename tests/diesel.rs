#![cfg(all(feature = "derive", feature = "diesel"))]

use cryptid_rs::{CryptidField, Field};
use diesel::{debug_query, pg::Pg, prelude::*, query_dsl::LoadQuery, sql_types::BigInt};

#[derive(CryptidField, Debug)]
#[cryptid(prefix = "user")]
struct UserId(Field<UserIdMarker>);

diesel::table! {
    users (id) {
        id -> BigInt,
        parent -> Nullable<BigInt>,
    }
}

#[test]
fn postgres_bigint_queries() {
    fn reads_ids<'q>(_: &impl LoadQuery<'q, PgConnection, (UserId, Option<UserId>)>) {}

    type RawId = Field<UserIdMarker>;
    let id = <UserId as Queryable<BigInt, Pg>>::build(-1).unwrap();
    let raw = <RawId as Queryable<BigInt, Pg>>::build(-1).unwrap();
    assert_eq!(u64::from(raw), u64::MAX);

    let query = users::table
        .filter(users::id.eq(&id))
        .filter(users::parent.eq(raw));
    reads_ids(&query);
    assert!(debug_query::<Pg, _>(&query).to_string().contains("WHERE"));
    let insert =
        diesel::insert_into(users::table).values((users::id.eq(raw), users::parent.eq(Some(&id))));
    assert!(debug_query::<Pg, _>(&insert).to_string().contains("INSERT"));
    assert_eq!(u64::from(id), u64::MAX);
}
