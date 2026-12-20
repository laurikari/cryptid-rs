use bytes::BytesMut;
use postgres_types::{FromSql, IsNull, ToSql, Type};

use crate::{Field, TypeMarker};

/// Error type shared by the PostgreSQL conversions for fields and derived IDs.
pub type PgError = Box<dyn std::error::Error + Sync + Send>;

impl<T: TypeMarker> ToSql for Field<T> {
    fn to_sql(&self, ty: &Type, out: &mut BytesMut) -> Result<IsNull, PgError> {
        (self.id as i64).to_sql(ty, out)
    }

    fn accepts(ty: &Type) -> bool {
        <i64 as ToSql>::accepts(ty)
    }

    postgres_types::to_sql_checked!();
}

impl<'a, T: TypeMarker> FromSql<'a> for Field<T> {
    fn from_sql(ty: &Type, raw: &'a [u8]) -> Result<Self, PgError> {
        i64::from_sql(ty, raw).map(|id| Self::from(id as u64))
    }

    fn accepts(ty: &Type) -> bool {
        <i64 as FromSql>::accepts(ty)
    }
}
