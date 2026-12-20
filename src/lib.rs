#![doc = include_str!("../README.md")]

mod codec;
mod config;
mod field;
#[cfg(any(feature = "postgres-types", feature = "sqlx", feature = "diesel"))]
mod postgres;
#[cfg(any(feature = "schemars", feature = "utoipa"))]
mod schema;

pub use codec::{Codec, Error};
pub use config::{Config, ConfigError};
pub use field::{Field, TypeMarker};

#[cfg(feature = "derive")]
pub use cryptid_derive::CryptidField;

// Paths for generated code without requiring direct dependencies in the caller.
#[cfg(feature = "derive")]
#[doc(hidden)]
pub mod __private {
    #[cfg(feature = "diesel")]
    pub use diesel;
    #[cfg(feature = "schemars")]
    pub use schemars;
    pub use serde;
    #[cfg(feature = "sqlx")]
    pub use sqlx;
    pub use uuid;
    #[cfg(feature = "postgres-types")]
    pub use {crate::postgres::PgError, bytes, postgres_types};
    #[cfg(feature = "utoipa")]
    pub use {crate::schema::openapi_schema, utoipa};
}
