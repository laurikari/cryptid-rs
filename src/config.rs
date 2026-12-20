use std::{cell::RefCell, collections::HashMap, fmt, rc::Rc, sync::OnceLock};

use hkdf::Hkdf;
use sha2::Sha256;

use crate::{Codec, Error};

static GLOBAL_CONFIG: OnceLock<Config> = OnceLock::new();

thread_local! {
    static LOCAL: RefCell<ThreadState> = RefCell::default();
}

// Replacing the override drops every codec built with the previous settings.
#[derive(Default)]
struct ThreadState {
    local_config: Option<Config>,
    codecs: HashMap<&'static str, Rc<Codec>>,
}

impl ThreadState {
    fn effective(&self) -> Option<&Config> {
        self.local_config.as_ref().or_else(|| GLOBAL_CONFIG.get())
    }
}

pub(crate) fn codec(prefix: &'static str) -> Result<Rc<Codec>, Error> {
    LOCAL.with_borrow_mut(|state| {
        if let Some(codec) = state.codecs.get(prefix) {
            return Ok(Rc::clone(codec));
        }
        let config = state.effective().ok_or(Error::NotConfigured)?;
        let codec = Rc::new(Codec::new(prefix, config));
        state.codecs.insert(prefix, Rc::clone(&codec));
        Ok(codec)
    })
}

/// Master key material and encoding settings for a [`Codec`](crate::Codec).
#[derive(Clone)]
pub struct Config {
    pub(crate) hmac_length: u8,
    pub(crate) hkdf: Hkdf<Sha256>,
    pub(crate) zero_pad_length: u8,
}

/// An invalid key or encoding setting, or a repeated call to [`Config::set_global`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// The global configuration was already set. The original remains in use.
    AlreadyConfigured,
    /// The master key was empty.
    EmptyKey,
    /// The requested authentication tag length is outside 4–8 bytes.
    InvalidMacLength,
    /// The requested minimum integer width is outside 3–8 bytes.
    InvalidZeroPadLength,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AlreadyConfigured => "global configuration is already set",
            Self::EmptyKey => "the master key must not be empty",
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
    /// Panics if the key is empty. For keys loaded at runtime, use [`Self::try_new`].
    #[track_caller]
    pub fn new(key: &[u8]) -> Self {
        match Self::try_new(key) {
            Ok(config) => config,
            Err(err) => panic!("{err}"),
        }
    }

    /// Uses the same defaults as [`Self::new`], returning [`ConfigError::EmptyKey`]
    /// if the key is empty.
    pub fn try_new(key: &[u8]) -> Result<Self, ConfigError> {
        if key.is_empty() {
            return Err(ConfigError::EmptyKey);
        }
        Ok(Self {
            hmac_length: 4,
            hkdf: Hkdf::new(None, key),
            zero_pad_length: 4,
        })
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
        LOCAL.set(ThreadState {
            local_config: Some(config),
            ..ThreadState::default()
        });
    }

    /// Clears the thread-local configuration for the current thread.
    pub fn clear_thread_local() {
        LOCAL.set(ThreadState::default());
    }

    /// Returns the thread-local configuration, falling back to the global one.
    pub fn effective() -> Option<Config> {
        LOCAL.with_borrow(|state| state.effective().cloned())
    }

    /// Returns the global configuration, ignoring any thread-local override.
    pub fn global() -> Option<Config> {
        GLOBAL_CONFIG.get().cloned()
    }
}
