use std::{fmt, sync::OnceLock};

use hkdf::Hkdf;
use sha2::Sha256;

use crate::field::clear_codec_cache;

static GLOBAL_CONFIG: OnceLock<Config> = OnceLock::new();

thread_local! {
    static THREAD_LOCAL_CONFIG: std::cell::RefCell<Option<Config>> =
        const { std::cell::RefCell::new(None) };
}

/// Master key material and encoding settings for a [`Codec`](crate::Codec).
#[derive(Clone)]
pub struct Config {
    pub(crate) hmac_length: u8,
    pub(crate) hkdf: Hkdf<Sha256>,
    pub(crate) zero_pad_length: u8,
}

/// An invalid encoding setting or a repeated call to [`Config::set_global`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// The global configuration was already set. The original remains in use.
    AlreadyConfigured,
    /// The requested authentication tag length is outside 4–8 bytes.
    InvalidMacLength,
    /// The requested minimum integer width is outside 3–8 bytes.
    InvalidZeroPadLength,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AlreadyConfigured => "global configuration is already set",
            Self::InvalidMacLength => "HMAC length must be 4 to 8 bytes",
            Self::InvalidZeroPadLength => "minimum integer width must be 3 to 8 bytes",
        })
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Uses a four-byte minimum integer width and a four-byte HMAC for strings.
    ///
    /// Supply 32 random bytes from a secret store. Keep the key stable across
    /// processes and restarts. HKDF does not turn a password into a strong key.
    ///
    /// # Panics
    ///
    /// Panics if the key is empty.
    pub fn new(key: &[u8]) -> Self {
        assert!(!key.is_empty(), "the master key must not be empty");
        Config {
            hmac_length: 4,
            hkdf: Hkdf::new(None, key),
            zero_pad_length: 4,
        }
    }

    /// Sets the truncated HMAC length for strings, in bytes (4 to 8).
    ///
    /// Eight bytes selects the full-width format for every ID, regardless of
    /// the minimum integer width. UUIDs always use this format.
    pub fn hmac_length(mut self, bytes: u8) -> Result<Self, ConfigError> {
        if !(4..=8).contains(&bytes) {
            return Err(ConfigError::InvalidMacLength);
        }
        self.hmac_length = bytes;
        Ok(self)
    }

    /// Sets the minimum integer width for strings, in bytes (3 to 8).
    ///
    /// Binary FF1 requires at least 20 bits, so even zero needs three bytes.
    /// Use eight to keep the encrypted integer width independent of its value.
    pub fn zero_pad_length(mut self, bytes: u8) -> Result<Self, ConfigError> {
        if !(3..=8).contains(&bytes) {
            return Err(ConfigError::InvalidZeroPadLength);
        }
        self.zero_pad_length = bytes;
        Ok(self)
    }

    /// Initializes the global configuration for [`Field`](crate::Field) once at startup.
    ///
    /// Further calls return [`ConfigError::AlreadyConfigured`] and leave the
    /// original configuration in effect on all threads.
    pub fn set_global(config: Config) -> Result<(), ConfigError> {
        GLOBAL_CONFIG
            .set(config)
            .map_err(|_| ConfigError::AlreadyConfigured)
    }

    /// Overrides the global configuration on the current thread until
    /// [`clear_thread_local`](Self::clear_thread_local) is called.
    ///
    /// This is useful in tests. Async tasks can share or move between threads,
    /// so this should not be used for per-request configuration.
    pub fn set_thread_local(config: Config) {
        THREAD_LOCAL_CONFIG.with(|tl_config| {
            *tl_config.borrow_mut() = Some(config);
        });
        clear_codec_cache();
    }

    /// Clears the thread-local configuration for the current thread.
    pub fn clear_thread_local() {
        THREAD_LOCAL_CONFIG.with(|tl_config| {
            *tl_config.borrow_mut() = None;
        });
        clear_codec_cache();
    }

    /// Accesses the effective configuration, checking thread-local first, then global.
    /// Thread-local configuration takes precedence over global configuration.
    pub fn effective() -> Option<Config> {
        THREAD_LOCAL_CONFIG
            .with(|config| config.borrow().clone())
            .or_else(Self::global)
    }

    /// Accesses the global configuration, if set.
    ///
    /// **Note**: Consider using `Config::effective()` instead, which checks
    /// thread-local configuration first.
    pub fn global() -> Option<Config> {
        GLOBAL_CONFIG.get().cloned()
    }
}
