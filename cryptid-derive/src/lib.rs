//! The derive macro for [cryptid-rs](https://docs.rs/cryptid-rs/).
//!
//! Enable `derive` on `cryptid-rs` and import `cryptid_rs::CryptidField`.
//! You don't need a separate dependency on `cryptid-derive`.
//!
//! ```toml
//! [dependencies]
//! cryptid-rs = { version = "1", features = ["derive"] }
//! ```

use proc_macro::TokenStream;
use quote::{format_ident, quote};
use syn::{Data, DeriveInput, Error, Fields, LitStr, Result, parse_macro_input};

/// Derive an ID wrapper and its type marker for a single-field tuple struct.
///
/// The wrapper must implement `Debug` so it works with any combination of
/// database features. The macro generates the marker by appending `Marker`
/// to the wrapper's name.
///
/// ```ignore
/// #[derive(Debug, cryptid_rs::CryptidField)]
/// #[cryptid(prefix = "user")]
/// struct UserId(cryptid_rs::Field<UserIdMarker>);
/// ```
///
/// The prefix must contain at least one character. Use ASCII letters,
/// digits, `-`, `.`, `_` or `~`. If you renamed `cryptid-rs` to `ids` in
/// Cargo.toml, use `#[cryptid(prefix = "user", crate = "ids")]`.
#[proc_macro_derive(CryptidField, attributes(cryptid))]
pub fn derive_cryptid_field(input: TokenStream) -> TokenStream {
    expand(parse_macro_input!(input as DeriveInput))
        .unwrap_or_else(Error::into_compile_error)
        .into()
}

fn options(input: &DeriveInput) -> Result<(String, syn::Path)> {
    let mut prefix = None;
    let mut crate_path = None;
    for attr in input.attrs.iter().filter(|a| a.path().is_ident("cryptid")) {
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("crate") {
                if crate_path.is_some() {
                    return Err(meta.error("duplicate crate path"));
                }
                crate_path = Some(meta.value()?.parse::<LitStr>()?.parse()?);
                return Ok(());
            }
            if !meta.path.is_ident("prefix") {
                return Err(meta.error("expected `prefix` or `crate`"));
            }
            if prefix.is_some() {
                return Err(meta.error("duplicate prefix"));
            }
            let literal: LitStr = meta.value()?.parse()?;
            let value = literal.value();
            if value.is_empty()
                || !value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-._~".contains(c))
            {
                return Err(Error::new(
                    literal.span(),
                    "expected a nonempty URL-safe prefix (A-Z, a-z, 0-9, -, ., _, ~)",
                ));
            }
            prefix = Some(value);
            Ok(())
        })?;
    }
    let prefix = prefix
        .ok_or_else(|| Error::new_spanned(&input.ident, r#"expected #[cryptid(prefix = "…")]"#))?;
    Ok((
        prefix,
        crate_path.unwrap_or_else(|| syn::parse_quote!(::cryptid_rs)),
    ))
}

fn expand(input: DeriveInput) -> Result<proc_macro2::TokenStream> {
    let name = &input.ident;
    let visibility = &input.vis;
    let marker = format_ident!("{}Marker", name);
    let is_newtype = matches!(&input.data, Data::Struct(s)
        if matches!(&s.fields, Fields::Unnamed(fields) if fields.unnamed.len() == 1));
    if !is_newtype || !input.generics.params.is_empty() {
        return Err(Error::new_spanned(
            name,
            format!(
                "expected a tuple struct such as `struct {name}(cryptid_rs::Field<{marker}>);`"
            ),
        ));
    }
    let (prefix, crate_path) = options(&input)?;

    let diesel_impl = cfg!(feature = "diesel").then(|| {
        let field = quote!(#crate_path::Field<#marker>);
        let types = [quote!(sql_types::BigInt), quote!(sql_types::Nullable<sql_types::BigInt>)];
        let bindings = types.iter().map(|sql_type| {
            // Field is Copy even if the user's wrapper isn't. Bind the inner
            // value to reuse Diesel's expression type for all borrow levels.
            let wrappers = [quote!(#name), quote!(&#name), quote!(&&#name)];
            quote! {
                impl serialize::ToSql<#sql_type, pg::Pg> for #name {
                    fn to_sql<'b>(&'b self, out: &mut serialize::Output<'b, '_, pg::Pg>) -> serialize::Result {
                        <#field as serialize::ToSql<#sql_type, pg::Pg>>::to_sql(&self.0, out)
                    }
                }

                #(impl expression::AsExpression<#sql_type> for #wrappers {
                    type Expression = <#field as expression::AsExpression<#sql_type>>::Expression;
                    fn as_expression(self) -> Self::Expression {
                        <#field as expression::AsExpression<#sql_type>>::as_expression(self.0)
                    }
                })*
            }
        });
        quote! {
            use #crate_path::__private::diesel::{deserialize, expression, pg, serialize, sql_types};
            #(#bindings)*

            impl deserialize::FromSql<sql_types::BigInt, pg::Pg> for #name {
                fn from_sql(bytes: pg::PgValue<'_>) -> deserialize::Result<Self> {
                    <#field as deserialize::FromSql<sql_types::BigInt, pg::Pg>>::from_sql(bytes).map(Self)
                }
            }

            impl deserialize::Queryable<sql_types::BigInt, pg::Pg> for #name {
                type Row = <#field as deserialize::Queryable<sql_types::BigInt, pg::Pg>>::Row;
                fn build(row: Self::Row) -> deserialize::Result<Self> {
                    <#field as deserialize::Queryable<sql_types::BigInt, pg::Pg>>::build(row).map(Self)
                }
            }
        }
    });

    let sqlx_impl = cfg!(feature = "sqlx").then(|| quote! {
        use #crate_path::__private::sqlx;

        impl sqlx::Type<sqlx::Postgres> for #name {
            fn type_info() -> sqlx::postgres::PgTypeInfo {
                <#crate_path::Field<#marker> as sqlx::Type<sqlx::Postgres>>::type_info()
            }
        }

        impl<'q> sqlx::Encode<'q, sqlx::Postgres> for #name {
            fn encode_by_ref(
                &self,
                buf: &mut sqlx::postgres::PgArgumentBuffer,
            ) -> Result<sqlx::encode::IsNull, sqlx::error::BoxDynError> {
                self.0.encode_by_ref(buf)
            }
        }

        impl<'r> sqlx::Decode<'r, sqlx::Postgres> for #name {
            fn decode(value: sqlx::postgres::PgValueRef<'r>) -> Result<Self, sqlx::error::BoxDynError> {
                #crate_path::Field::decode(value).map(Self)
            }
        }
    });

    let postgres_impl = cfg!(feature = "postgres-types").then(|| quote! {
        use #crate_path::__private::{bytes, postgres_types as pg_types};

        impl pg_types::ToSql for #name {
            fn to_sql(&self, ty: &pg_types::Type, out: &mut bytes::BytesMut) -> Result<pg_types::IsNull, #crate_path::__private::PgError> {
                pg_types::ToSql::to_sql(&self.0, ty, out)
            }

            fn accepts(ty: &pg_types::Type) -> bool {
                <#crate_path::Field<#marker> as pg_types::ToSql>::accepts(ty)
            }

            pg_types::to_sql_checked!();
        }

        impl<'a> pg_types::FromSql<'a> for #name {
            fn from_sql(ty: &pg_types::Type, raw: &'a [u8]) -> Result<Self, #crate_path::__private::PgError> {
                pg_types::FromSql::from_sql(ty, raw).map(Self)
            }

            fn accepts(ty: &pg_types::Type) -> bool {
                <#crate_path::Field<#marker> as pg_types::FromSql>::accepts(ty)
            }
        }
    });

    let schemars_impl = cfg!(feature = "schemars").then(|| {
        quote! {
            use #crate_path::__private::schemars;

            impl schemars::JsonSchema for #name {
                fn schema_name() -> ::std::borrow::Cow<'static, str> {
                    ::std::borrow::Cow::Borrowed(stringify!(#name))
                }

                fn schema_id() -> ::std::borrow::Cow<'static, str> {
                    ::std::borrow::Cow::Borrowed(::core::any::type_name::<Self>())
                }

                fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
                    <#crate_path::Field<#marker> as schemars::JsonSchema>::json_schema(generator)
                }
            }
        }
    });

    let utoipa_impl = cfg!(feature = "utoipa").then(|| {
        let description = description(&name.to_string());
        quote! {
            use #crate_path::__private::utoipa;

            impl utoipa::PartialSchema for #name {
                fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
                    #crate_path::__private::openapi_schema::<#marker>(stringify!(#name), #description)
                }
            }

            impl utoipa::ToSchema for #name {}
        }
    });

    Ok(quote! {
        #[doc = concat!("Type marker for `", stringify!(#name), "`.")]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #visibility struct #marker;

        // Scope imports to one expansion, even when a module defines several IDs.
        const _: () = {
            use ::core::result::Result;
            use #crate_path::__private::{serde, uuid};

            // A downstream crate can enable Diesel or postgres-types at any time.
            fn require_debug<T: ::core::fmt::Debug>() {}
            let _ = require_debug::<#name>;

            impl #crate_path::TypeMarker for #marker {
                fn name() -> &'static str { #prefix }
            }

            impl #name {
                /// Encodes the ID as a UUID. Panics if no configuration is set.
                pub fn encode_uuid(self) -> uuid::Uuid {
                    self.0.encode_uuid()
                }

                /// Checks and decodes a UUID for this ID type.
                pub fn decode_uuid(uuid: uuid::Uuid) -> Result<Self, #crate_path::Error> {
                    #crate_path::Field::decode_uuid(uuid).map(Self)
                }
            }

            impl ::core::str::FromStr for #name {
                type Err = #crate_path::Error;
                fn from_str(encoded: &str) -> Result<Self, Self::Err> {
                    encoded.parse().map(Self)
                }
            }

            impl From<u64> for #name {
                fn from(id: u64) -> Self { Self(#crate_path::Field::from(id)) }
            }

            impl From<#name> for u64 {
                fn from(field: #name) -> Self { field.0.into() }
            }

            // Preserve the BIGINT conversions used by sqlx::query_as!.
            impl From<i64> for #name {
                fn from(id: i64) -> Self { Self::from(id as u64) }
            }

            // Unsuffixed literals in UserId::from(42) default to i32.
            impl From<i32> for #name {
                fn from(id: i32) -> Self { Self::from(i64::from(id)) }
            }

            impl From<#name> for i64 {
                fn from(field: #name) -> Self { u64::from(field) as i64 }
            }

            impl ::core::fmt::Display for #name {
                fn fmt(&self, f: &mut ::core::fmt::Formatter) -> ::core::fmt::Result {
                    ::core::fmt::Display::fmt(&self.0, f)
                }
            }

            impl ::core::ops::Deref for #name {
                type Target = #crate_path::Field<#marker>;
                fn deref(&self) -> &Self::Target { &self.0 }
            }

            impl ::core::ops::DerefMut for #name {
                fn deref_mut(&mut self) -> &mut Self::Target { &mut self.0 }
            }

            impl serde::Serialize for #name {
                fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                    self.0.serialize(serializer)
                }
            }

            impl<'de> serde::Deserialize<'de> for #name {
                fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                    #crate_path::Field::deserialize(deserializer).map(Self)
                }
            }

            #diesel_impl
            #sqlx_impl
            #postgres_impl
            #schemars_impl
            #utoipa_impl
        };
    })
}

fn description(name: &str) -> String {
    let mut result = String::new();
    for (idx, ch) in name.strip_suffix("Id").unwrap_or(name).chars().enumerate() {
        if idx != 0 && ch.is_uppercase() {
            result.push(' ');
            result.push(ch.to_ascii_lowercase());
        } else {
            result.push(ch);
        }
    }
    result.push_str(" identifier.");
    result
}
