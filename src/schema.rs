use std::borrow::Cow;

use crate::{Field, TypeMarker};

// OpenAPI component keys must be unique and use only letters, digits, dot,
// dash and underscore. Escape the separator too so names can't collide.
fn component_name<T: TypeMarker>() -> Cow<'static, str> {
    use std::fmt::Write;

    let mut name = String::from("Cryptid_");
    for byte in T::name().bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' => name.push(byte as char),
            _ => write!(name, "_{byte:02X}").unwrap(),
        }
    }
    Cow::Owned(name)
}

// Handwritten markers can contain any regex metacharacter.
fn pattern<T: TypeMarker>() -> String {
    let mut pattern = String::from("^");
    for ch in T::name().chars() {
        if r"\.^$|?*+()[]{}".contains(ch) {
            pattern.push('\\');
        }
        pattern.push(ch);
    }
    pattern.push_str("_[0-9A-Za-z]+$");
    pattern
}

#[cfg(feature = "schemars")]
impl<T: TypeMarker> schemars::JsonSchema for Field<T> {
    fn schema_name() -> Cow<'static, str> {
        component_name::<T>()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({ "type": "string", "pattern": pattern::<T>() })
    }
}

#[cfg(feature = "utoipa")]
use utoipa::openapi::{
    RefOr,
    schema::{ObjectBuilder, Schema, Type},
};

/// Builds the OpenAPI string schema using the prefix from the ID's marker.
#[cfg(feature = "utoipa")]
pub fn openapi_schema<T: TypeMarker>(title: &str, description: &str) -> RefOr<Schema> {
    ObjectBuilder::new()
        .schema_type(Type::String)
        .title(Some(title))
        .description(Some(description))
        .pattern(Some(pattern::<T>()))
        .examples([format!("{}_1a2b3c4d5ef", T::name())])
        .build()
        .into()
}

#[cfg(feature = "utoipa")]
impl<T: TypeMarker> utoipa::PartialSchema for Field<T> {
    fn schema() -> RefOr<Schema> {
        openapi_schema::<T>(
            &component_name::<T>(),
            &format!("{} identifier.", T::name()),
        )
    }
}

#[cfg(feature = "utoipa")]
impl<T: TypeMarker> utoipa::ToSchema for Field<T> {
    fn name() -> Cow<'static, str> {
        component_name::<T>()
    }
}
