use std::fmt;
use std::hash::{Hash, Hasher};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

use crate::{Error, config};

/// Identifies a distinct kind of object for [`Field`].
pub trait TypeMarker: std::fmt::Debug {
    /// A stable, unique prefix for this type, without the trailing underscore.
    const PREFIX: &'static str;
}

/// A type-safe object ID backed by a `u64`.
///
/// Serde and [`std::fmt::Display`] use a prefixed string. The optional
/// Diesel, SQLx and postgres-types integrations use the raw PostgreSQL `BIGINT` value.
///
/// Initialize [`crate::Config::set_global`] before formatting or encoding IDs. Without
/// a global or thread-local configuration, formatting and [`Self::encode_uuid`]
/// panic, while parsing and Serde operations return an error.
#[cfg_attr(feature = "diesel", derive(diesel::expression::AsExpression))]
#[cfg_attr(feature = "diesel", diesel(sql_type = diesel::sql_types::BigInt))]
#[derive(Debug)]
pub struct Field<T: TypeMarker> {
    id: u64,
    _marker: std::marker::PhantomData<T>,
}

// Deriving these traits would require the marker to implement them too.
impl<T: TypeMarker> Copy for Field<T> {}

impl<T: TypeMarker> Clone for Field<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: TypeMarker> PartialEq for Field<T> {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl<T: TypeMarker> Eq for Field<T> {}

impl<T: TypeMarker> Hash for Field<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}

impl<T: TypeMarker> From<u64> for Field<T> {
    fn from(id: u64) -> Self {
        Self {
            id,
            _marker: std::marker::PhantomData,
        }
    }
}

impl<T: TypeMarker> From<Field<T>> for u64 {
    /// Returns the raw `u64` value.
    fn from(field: Field<T>) -> Self {
        field.id
    }
}

impl<T: TypeMarker> fmt::Display for Field<T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let codec = config::codec(T::PREFIX).expect("initialize Config before formatting IDs");
        f.write_str(&codec.encode(self.id))
    }
}

impl<T: TypeMarker> Field<T> {
    /// Encrypts the ID into a `Uuid` value.
    ///
    /// # Panics
    ///
    /// Panics if no global or thread-local configuration has been set.
    pub fn encode_uuid(self) -> Uuid {
        let codec = config::codec(T::PREFIX).expect("initialize Config before encoding UUIDs");
        codec.encode_uuid(self.id)
    }

    /// Decrypts a `Uuid` value back into a `Field<T>`.
    pub fn decode_uuid(uuid: Uuid) -> Result<Self, Error> {
        config::codec(T::PREFIX)?.decode_uuid(uuid).map(Self::from)
    }
}

impl<T: TypeMarker> Serialize for Field<T> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let codec = config::codec(T::PREFIX).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&codec.encode(self.id))
    }
}

impl<'de, T: TypeMarker> Deserialize<'de> for Field<T> {
    fn deserialize<D>(deserializer: D) -> Result<Field<T>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

impl<T: TypeMarker> std::str::FromStr for Field<T> {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        config::codec(T::PREFIX)?.decode(s).map(Self::from)
    }
}
