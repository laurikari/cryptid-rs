# Cryptid-rs

Keep integer keys in your database and expose IDs like `user_VTa3YCz2u3C`
in URLs and JSON. A `Field<User>` and a `Field<Order>` are distinct Rust types.
Their prefixes also distinguish them when parsing strings.

Cryptid 1.0 requires Rust 1.85 or newer. Both crates use the 2024 edition.
Applications can keep their existing edition.

```toml
[dependencies]
cryptid-rs = "1"
serde_json = "1"
```

## Typed IDs

Choose a unique, stable, URL-safe prefix for each object type. Set the global
configuration once at startup, before formatting or serializing IDs.

```rust
use cryptid_rs::{Config, Field, TypeMarker};

#[derive(Debug)]
struct User;

impl TypeMarker for User {
    const PREFIX: &'static str = "user";
}

type UserId = Field<User>;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = [7; 32]; // Example only. Load a persistent random key in production.
    let config = Config::try_new(&key)?;
    Config::set_global(config)?;

    let id = UserId::from(123);
    let json = serde_json::to_string(&id)?;
    assert_eq!(json, r#""user_VTa3YCz2u3C""#);
    assert_eq!(serde_json::from_str::<UserId>(&json)?, id);
    assert_eq!(id.to_string().parse::<UserId>()?, id);
    assert_eq!(u64::from(id), 123);
    Ok(())
}
```

For explicit key management, create a `Codec` directly. This also works when
different tenants need different keys.

```rust
use cryptid_rs::{Codec, Config};

let config = Config::new(&[7; 32]); // Example key only.
let users = Codec::new("user", &config);
assert_eq!(users.decode("user_VTa3YCz2u3C"), Ok(123));

// Use a separate prefix for UUIDs with the default string settings.
let uuids = Codec::new("user-uuid", &config);
assert_eq!(uuids.decode_uuid(uuids.encode_uuid(123)), Ok(123));
```

## How long are the IDs?

For strings, add the length of the prefix and one character for the
underscore. For example, `user_VTa3YCz2u3C` is 16 characters long.

| Format | Length |
| --- | --- |
| Default | 11 characters through `u32::MAX`, up to 17 for larger keys |
| `zero_pad_length(8)` with the default tag | 17 characters |
| `hmac_length(8)` | Up to 22 characters. Base62 omits leading zeros. |
| UUID | 16 bytes, or 36 characters with hyphens. No prefix. |

## Optional features

The default build includes Serde and UUID support.

Use the type alias above for a plain ID, or a newtype to add your own methods.
With `features = ["derive"]`, `CryptidField` implements `TypeMarker`,
conversions, parsing, display and Serde for the newtype.

```rust,ignore
use cryptid_rs::{CryptidField, Field};

#[derive(CryptidField, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cryptid(prefix = "user")]
struct UserId(Field<Self>);
```

All five integrations below support both `Field<T>` and derived IDs.

| Feature | Adds |
| --- | --- |
| `diesel` | PostgreSQL `BIGINT` support via Diesel 2 |
| `postgres-types` | PostgreSQL `BIGINT` support for `postgres` and `tokio-postgres` |
| `sqlx` | PostgreSQL `BIGINT` support via SQLx 0.8. The application chooses its runtime and TLS features. |
| `schemars` | JSON Schema string definitions via Schemars 1 |
| `utoipa` | OpenAPI string schemas via Utoipa 5. Enables `derive`. |

Derive `Debug` on the wrapper even if you don't use a database. This lets
another crate enable Diesel or `postgres-types` without changing your ID type.
All three PostgreSQL adapters preserve the raw integer's bits, so
values above `i64::MAX` appear as negative `BIGINT`s.

Schemas describe the prefix and base62 syntax. Parsing the ID also verifies
its authentication tag. Generating schemas requires no key.

When deriving Utoipa's `ToSchema`, declare fields as `id: UserId` using the
type alias or newtype above. Writing `id: Field<User>` directly fails with Utoipa 5.5.
Give derived ID types distinct names within an OpenAPI document.

## Web handlers

For `/users/{id}`, use `Path(id): Path<UserId>` in
[Axum](https://docs.rs/axum/latest/axum/extract/struct.Path.html) or
`id: web::Path<UserId>` in [Actix Web](https://docs.rs/actix-web/latest/actix_web/web/struct.Path.html).
Both use Serde, so you don't need any extra Cryptid features.

## Two keys in an async tool

Serde uses the configuration of the thread doing the work. Async tasks can
share a thread or move between threads, so don't keep a thread-local override
across `.await`.

The example in `examples/async_serde.rs` reads a development ID on a dedicated
thread with `Config::set_thread_local`. It then sets the test key once with
`Config::set_global` and serializes the same ID again.

```sh
cargo run --example async_serde --features derive
```

## Keys and security

- Generate 32 random bytes once, store them in a secret manager and use the
  same bytes on every instance. Keep a recoverable backup. Losing the key
  makes existing IDs unreadable. A leaked key lets others read and issue IDs.
- The same key, prefix, settings and number always produce the same ID.
  By default, the length can reveal the approximate size of the number.
  Use `zero_pad_length(8)` to keep the integer width fixed.
- Each type gets separate encryption and authentication keys via
  [HKDF-SHA256](https://www.rfc-editor.org/rfc/rfc5869#section-3.2).
  Cryptid encrypts the integer with binary FF1 using AES-256, then checks a
  truncated HMAC-SHA256 over the ciphertext before decrypting.
- The compact default keeps a 4-byte tag for compatibility. Short tags need
  [limits on failed verifications](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-224.ipd.pdf#page=16).
  Prefer `hmac_length(8)` for new deployments when space permits. It uses
  an 8-byte integer and an 8-byte tag, as does the UUID representation.
- Keep [one tag length per authentication key](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-224.ipd.pdf#page=16).
  Strings and UUIDs share that key for a given master key and prefix. If you
  expose both, use `hmac_length(8)` or give each format its own prefix.
- [Check authorization](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
  for every object. Anyone who sees a valid ID can reuse it.

Changing keys, prefixes or settings can change public IDs. For a planned
rotation, issue new IDs under a new prefix and use separate codecs for the
two versions while migrating links. Retire the old codec when the migration
is complete.

### Separating passkey handles from public IDs

If you used `UserId` for both, leave its key, prefix and settings alone so
links stay valid. Keep the exact [WebAuthn user handle](https://www.w3.org/TR/webauthn-3/#user-handle)
bytes for each account. If you computed handles on demand, reproduce them
once with the original settings and byte representation. Check that every
enrolled account has a stored handle before switching.

Use `Codec::new("user-uuid", &config)` only for an account's first handle.
Store it and reuse it for every passkey on that account. UUIDs carry no
prefix. At sign-in, match any returned handle to the stored account and
credential as part of
[WebAuthn verification](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion).

```sh
cargo run --example passkey_handles --features derive
```

## Upgrading from 0.2

If a Rust 2021 application on Rust 1.85 resolves dependencies that require a
newer compiler, set [`resolver.incompatible-rust-versions = "fallback"`](https://doc.rust-lang.org/cargo/reference/config.html#resolverincompatible-rust-versions)
in the application's `.cargo/config.toml` before updating its lockfile.
Rust 2024 workspaces use this setting by default.

Default string and UUID encodings are unchanged if you keep the same key
and prefix. You can [separate passkey handles from public IDs](#separating-passkey-handles-from-public-ids)
in a later step.

- Enable `diesel` explicitly if needed. If upgrading from 0.2.0, select your
  SQLx runtime and TLS features in the application.
- If you derive `Serialize` or `Deserialize` on your own structs, enable
  `serde`'s `derive` feature. Cryptid no longer enables it for you.
- Handle the result of `Config::set_global`. Repeated calls return
  `ConfigError::AlreadyConfigured`. `Config::new` now panics on an empty key.
  Use `Config::try_new` to get `ConfigError::EmptyKey` instead.
- In `TypeMarker` implementations, replace `fn name()` with an associated
  constant such as `const PREFIX: &'static str = "user";`.
- For derived IDs, change `struct UserId(Field<UserIdMarker>);` to
  `struct UserId(Field<Self>);` and derive `Debug`. The macro no longer
  generates `UserIdMarker` or implements `Deref` and `DerefMut`. The UUID
  methods and conversions to and from `u64` still work.
- Use `text.parse::<UserId>()` or import `std::str::FromStr` to call
  `UserId::from_str`. Derived IDs require a nonempty prefix containing only
  ASCII letters, digits, `-`, `.`, `_` or `~`.
- `UserId::from` on a derived ID now accepts both `u64` and `i64`. For integer
  literals above `i32::MAX`, specify the type, e.g. `UserId::from(4_000_000_000_u64)`.
- Use a wildcard arm when matching `Error` or `ConfigError`. The
  `EncryptionFailed` and `InvalidVersion` variants have been removed.

Review custom formats before upgrading. Minimum integer widths are now 3–8
bytes and tags are 4–8 bytes. If you used `hmac_length(8)` with a minimum
width below 8 (including the default of 4), strings for values below 2⁵⁶
change. With an 8-byte tag, 1.0 always encodes an 8-byte integer. Reissue
those IDs and any IDs outside the supported settings from the original
database keys.
