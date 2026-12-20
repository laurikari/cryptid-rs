use crate::{Field, TypeMarker};

// PostgreSQL BIGINT is signed. Keep all 64 bits in both directions.
impl<T: TypeMarker> Field<T> {
    fn to_bigint(self) -> i64 {
        u64::from(self) as i64
    }

    fn from_bigint(id: i64) -> Self {
        Self::from(id as u64)
    }
}

#[cfg(feature = "diesel")]
mod diesel_pg {
    use diesel::{
        deserialize::{self, FromSql, Queryable},
        pg::{Pg, PgValue},
        serialize::{self, Output, ToSql},
        sql_types::BigInt,
    };

    use super::{Field, TypeMarker};

    impl<T: TypeMarker> ToSql<BigInt, Pg> for Field<T> {
        fn to_sql(&self, out: &mut Output<'_, '_, Pg>) -> serialize::Result {
            <i64 as ToSql<BigInt, Pg>>::to_sql(&self.to_bigint(), &mut out.reborrow())
        }
    }

    impl<T: TypeMarker> FromSql<BigInt, Pg> for Field<T> {
        fn from_sql(bytes: PgValue<'_>) -> deserialize::Result<Self> {
            <i64 as FromSql<BigInt, Pg>>::from_sql(bytes).map(Self::from_bigint)
        }
    }

    impl<T: TypeMarker> Queryable<BigInt, Pg> for Field<T> {
        type Row = i64;

        fn build(row: Self::Row) -> deserialize::Result<Self> {
            Ok(Self::from_bigint(row))
        }
    }
}

#[cfg(feature = "sqlx")]
mod sqlx_pg {
    use sqlx::{
        Decode, Encode, Postgres, Type,
        encode::IsNull,
        error::BoxDynError,
        postgres::{PgArgumentBuffer, PgTypeInfo, PgValueRef},
    };

    use super::{Field, TypeMarker};

    impl<T: TypeMarker> Type<Postgres> for Field<T> {
        fn type_info() -> PgTypeInfo {
            <i64 as Type<Postgres>>::type_info()
        }
    }

    impl<'q, T: TypeMarker> Encode<'q, Postgres> for Field<T> {
        fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
            <i64 as Encode<Postgres>>::encode_by_ref(&self.to_bigint(), buf)
        }
    }

    impl<'r, T: TypeMarker> Decode<'r, Postgres> for Field<T> {
        fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
            <i64 as Decode<Postgres>>::decode(value).map(Self::from_bigint)
        }
    }
}

/// Error type shared by the PostgreSQL conversions for fields and derived IDs.
#[cfg(feature = "postgres-types")]
pub type PgError = Box<dyn std::error::Error + Sync + Send>;

#[cfg(feature = "postgres-types")]
mod pg {
    use bytes::BytesMut;
    use postgres_types::{FromSql, IsNull, ToSql, Type};

    use super::{Field, PgError, TypeMarker};

    impl<T: TypeMarker> ToSql for Field<T> {
        fn to_sql(&self, ty: &Type, out: &mut BytesMut) -> Result<IsNull, PgError> {
            self.to_bigint().to_sql(ty, out)
        }

        fn accepts(ty: &Type) -> bool {
            <i64 as ToSql>::accepts(ty)
        }

        postgres_types::to_sql_checked!();
    }

    impl<'a, T: TypeMarker> FromSql<'a> for Field<T> {
        fn from_sql(ty: &Type, raw: &'a [u8]) -> Result<Self, PgError> {
            i64::from_sql(ty, raw).map(Self::from_bigint)
        }

        fn accepts(ty: &Type) -> bool {
            <i64 as FromSql>::accepts(ty)
        }
    }
}
