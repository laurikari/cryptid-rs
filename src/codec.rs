use std::fmt;

use aes::Aes256;
use fpe::ff1::{BinaryNumeralString, FF1};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use uuid::Uuid;

use crate::Config;

type HmacSha256 = Hmac<Sha256>;

/// A configuration or decoding error.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The suffix is not a canonical base62 encoding of a 128-bit integer.
    DecodingFailed,
    /// FF1 could not decrypt the integer.
    DecryptionFailed,
    /// A `Field` operation needs a global or thread-local configuration.
    NotConfigured,
    /// The authentication tag did not match the ciphertext for this key and type.
    IncorrectMAC,
    /// The integer width or tag length is inconsistent with the configuration.
    InvalidDataLength,
    /// The ID has a different type prefix or is missing its separator.
    InvalidPrefix {
        /// Prefix through the last underscore, or an empty string if absent.
        received: String,
        /// Configured prefix including the trailing underscore.
        expected: String,
    },
    /// The byte marking the end of a variable-width ID is missing or incorrect.
    SentinelMismatch {
        /// The last nonzero byte, or zero if all bytes were zero.
        received: u8,
        /// The marker byte used by the encoder.
        expected: u8,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::DecodingFailed => f.write_str("invalid base62 identifier"),
            Error::DecryptionFailed => f.write_str("FF1 decryption failed"),
            Error::NotConfigured => f.write_str("initialize Config before using Field"),
            Error::IncorrectMAC => f.write_str("incorrect MAC"),
            Error::InvalidDataLength => f.write_str("invalid data length"),
            Error::SentinelMismatch { received, expected } => {
                write!(f, "Sentinel byte was {received}, expected {expected}")
            }
            Error::InvalidPrefix { received, expected } => {
                write!(f, "Prefix was {received}, expected {expected}")
            }
        }
    }
}

impl From<base62::DecodeError> for Error {
    fn from(_: base62::DecodeError) -> Error {
        Error::DecodingFailed
    }
}

impl std::error::Error for Error {}

const SENTINEL: u8 = 1;

/// Encodes and decodes one type of identifier without using global state.
///
/// ```
/// use cryptid_rs::{Codec, Config};
///
/// let config = Config::new(&[7; 32]).hmac_length(8)?; // Example key only.
/// let users = Codec::new("user", &config);
/// let id = users.encode(12345);
/// assert_eq!(users.decode(&id), Ok(12345));
/// assert_eq!(users.decode_uuid(users.encode_uuid(12345)), Ok(12345));
/// # Ok::<(), cryptid_rs::ConfigError>(())
/// ```
pub struct Codec {
    ff1: FF1<Aes256>,
    hmac: HmacSha256,
    hmac_length: usize,
    prefix: String,
    zero_pad_length: usize,
}

impl Codec {
    /// Derives separate FF1 and HMAC keys for this object type.
    ///
    /// Choose a unique, stable, URL-safe name without the trailing separator.
    pub fn new(name: &str, config: &Config) -> Self {
        let derive_key = |purpose: &[u8]| {
            let mut key = [0; 32];
            config
                .hkdf
                .expand_multi_info(&[name.as_bytes(), purpose], &mut key)
                .expect("32 bytes is a valid HKDF-SHA256 output length");
            key
        };
        Self {
            ff1: FF1::new(&derive_key(b"/ff1"), 2).expect("binary radix"),
            hmac: HmacSha256::new_from_slice(&derive_key(b"/hmac")).expect("32-byte HMAC key"),
            hmac_length: config.hmac_length.into(),
            prefix: format!("{name}_"),
            // A full tag and a u64 leave no space for a length marker.
            zero_pad_length: if config.hmac_length == 8 {
                8
            } else {
                config.zero_pad_length.into()
            },
        }
    }

    /// Returns the type prefix and the authenticated integer in base62.
    pub fn encode(&self, num: u64) -> String {
        let bytes = self.encrypt(num, self.zero_pad_length, self.hmac_length);
        format!(
            "{}{}",
            self.prefix,
            base62::encode(u128::from_le_bytes(bytes))
        )
    }

    /// Checks the prefix, framing and HMAC before decrypting an ID.
    pub fn decode(&self, encoded: &str) -> Result<u64, Error> {
        let (received, tail) = encoded.split_at(encoded.rfind('_').map_or(0, |i| i + 1));
        if received != self.prefix {
            return Err(Error::InvalidPrefix {
                received: received.to_owned(),
                expected: self.prefix.clone(),
            });
        }
        // A base62 u128 has at most 22 digits and no leading zeros.
        if tail.len() > 22 || (tail.len() > 1 && tail.starts_with('0')) {
            return Err(Error::DecodingFailed);
        }
        let bytes = base62::decode(tail)?.to_le_bytes();
        let data = if self.hmac_length == 8 {
            &bytes[..]
        } else {
            let end = bytes.iter().rposition(|&b| b != 0).unwrap_or(0);
            if bytes[end] != SENTINEL {
                return Err(Error::SentinelMismatch {
                    received: bytes[end],
                    expected: SENTINEL,
                });
            }
            &bytes[..end]
        };
        self.decrypt(data, self.zero_pad_length, self.hmac_length)
    }

    /// Stores the full eight-byte integer and eight-byte tag in a UUID.
    ///
    /// The UUID serves as a 128-bit container with no fixed version or variant.
    pub fn encode_uuid(&self, num: u64) -> Uuid {
        Uuid::from_bytes(self.encrypt(num, 8, 8))
    }

    /// Verifies and decrypts a UUID for this object type.
    pub fn decode_uuid(&self, uuid: Uuid) -> Result<u64, Error> {
        self.decrypt(uuid.as_bytes(), 8, 8)
    }

    // Little-endian ciphertext and tag, followed by a marker when the width
    // varies. This preserves high zero bytes when converting through u128.
    fn encrypt(&self, num: u64, min_width: usize, tag_len: usize) -> [u8; 16] {
        let width = integer_width(num, min_width);
        let plaintext = BinaryNumeralString::from_bytes_le(&num.to_le_bytes()[..width]);
        let ciphertext = self
            .ff1
            .encrypt(&[], &plaintext)
            .expect("validated binary FF1 input of 3 to 8 bytes")
            .to_bytes_le();
        let tag = self
            .hmac
            .clone()
            .chain_update(&ciphertext)
            .finalize()
            .into_bytes();

        let mut bytes = [0; 16];
        let end = width + tag_len;
        bytes[..width].copy_from_slice(&ciphertext);
        bytes[width..end].copy_from_slice(&tag[..tag_len]);
        if end < bytes.len() {
            bytes[end] = SENTINEL;
        }
        bytes
    }

    fn decrypt(&self, data: &[u8], min_width: usize, tag_len: usize) -> Result<u64, Error> {
        if !(min_width + tag_len..=8 + tag_len).contains(&data.len()) {
            return Err(Error::InvalidDataLength);
        }
        let (ciphertext, tag) = data.split_at(data.len() - tag_len);
        self.hmac
            .clone()
            .chain_update(ciphertext)
            .verify_truncated_left(tag)
            .map_err(|_| Error::IncorrectMAC)?;

        let plaintext = self
            .ff1
            .decrypt(&[], &BinaryNumeralString::from_bytes_le(ciphertext))
            .map_err(|_| Error::DecryptionFailed)?
            .to_bytes_le();
        let mut bytes = [0; 8];
        bytes[..plaintext.len()].copy_from_slice(&plaintext);
        let num = u64::from_le_bytes(bytes);
        if integer_width(num, min_width) != plaintext.len() {
            return Err(Error::InvalidDataLength);
        }
        Ok(num)
    }
}

fn integer_width(num: u64, min_width: usize) -> usize {
    min_width.max(8 - num.leading_zeros() as usize / 8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConfigError;
    use rand::RngExt;

    #[test]
    fn test_defaults() {
        let codec = Codec::new("test", &Config::try_new(b"Test key here").unwrap());
        let test_cases = [
            (0, "test_g1HdsEGpXp5"),
            (1, "test_bTPc8uxHEwv"),
            (2, "test_dZ0iJdcLBgB"),
            (123, "test_hHLBCl4rZ3u"),
            (u64::MAX, "test_20cMzlnhTkILdJzWt"),
        ];

        for (input, expected) in test_cases {
            assert_eq!(codec.encode(input), expected);
            assert_eq!(codec.decode(expected).unwrap(), input);
        }
    }

    #[test]
    fn string_lengths() {
        let config = Config::new(&[7; 32]);
        let users = Codec::new("user", &config);
        assert_eq!(users.encode(u32::MAX.into()).len(), "user_".len() + 11);
        assert_eq!(users.encode(u64::MAX).len(), "user_".len() + 17);

        let padded = Codec::new("user", &config.zero_pad_length(8).unwrap());
        for id in [0, u32::MAX.into(), u64::MAX] {
            assert_eq!(padded.encode(id).len(), "user_".len() + 17);
        }
    }

    #[test]
    fn test_uuid() {
        let codec = Codec::new("test", &Config::new(b"Test key here"));
        let test_cases = [
            (0, "59142369-adeb-8ef9-a1be-28f61c05d4d6"),
            (1, "93196956-2d32-d8d2-54f7-9a86fc765f3a"),
            (2, "3c10f25c-005e-6f6f-87a9-781efe02d14d"),
            (123, "571fd9d5-e133-f7b0-b0df-f444e4dd1127"),
            (u64::MAX, "a3b06cf5-dd4d-3f09-4000-9d3519d4d6c2"),
        ];

        for &(input, expected) in &test_cases {
            let uuid = Uuid::parse_str(expected).unwrap();
            assert_eq!(codec.encode_uuid(input), uuid);

            // Test roundtrip
            let decoded = codec.decode_uuid(uuid).unwrap();
            assert_eq!(decoded, input, "Failed to decode UUID for input: {}", input);
        }
    }

    #[test]
    fn full_width_format() {
        let config = Config::new(b"Test key here").hmac_length(8).unwrap();
        let codec = Codec::new("test", &config);
        let explicit = Codec::new("test", &config.zero_pad_length(8).unwrap());
        for (num, expected) in [
            (0, "test_6XNFaHOCeuIBNvRT4pIrVZ"),
            (1, "test_1m9BJW23Jk5hSIlfPxoboZ"),
            (2, "test_2MpvWPgnp5j1dIqFnJVOjU"),
            (123, "test_1BirgT1ZJhfSsKFLgxA5gt"),
            (u64::MAX, "test_5vegfyOLrrmwtgznQByI4J"),
        ] {
            assert_eq!(codec.encode(num), expected);
            assert_eq!(explicit.encode(num), expected);
            assert_eq!(codec.decode(expected), Ok(num));
        }
    }

    #[test]
    fn test_decode_errors() {
        let codec = Codec::new("test", &Config::new(b"Test key here"));

        assert_eq!(
            codec.decode("hHLBCl4rZ3u"),
            Err(Error::InvalidPrefix {
                received: "".to_string(),
                expected: "test_".to_string()
            })
        );

        assert_eq!(
            codec.decode("_hHLBCl4rZ3u"),
            Err(Error::InvalidPrefix {
                received: "_".to_string(),
                expected: "test_".to_string()
            })
        );

        assert_eq!(
            codec.decode("wrong_hHLBCl4rZ3u"),
            Err(Error::InvalidPrefix {
                received: "wrong_".to_string(),
                expected: "test_".to_string()
            })
        );

        assert_eq!(
            codec.decode("test_iHLBCl4rZ3u"),
            Err(Error::SentinelMismatch {
                received: 2,
                expected: SENTINEL,
            })
        );

        // Tampering with any part gives a MAC error.
        assert_eq!(codec.decode("test_hHLBCl4rZ3v"), Err(Error::IncorrectMAC));
        assert_eq!(codec.decode("test_hHMBCl4rZ3u"), Err(Error::IncorrectMAC));

        // Invalid characters aren't allowed.
        assert_eq!(codec.decode("test_hHLBCl+rZ3u"), Err(Error::DecodingFailed));

        // And just to validate the above, check that the correct string does decode.
        assert_eq!(codec.decode("test_hHLBCl4rZ3u"), Ok(123));
    }

    #[test]
    fn roundtrips_at_every_width() {
        use rand::{SeedableRng, rngs::SmallRng};

        let mut rng = SmallRng::seed_from_u64(42);
        let config = Config::new(&[7; 32]);
        for tag in 4..=8 {
            for pad in 3..=8 {
                let settings = config
                    .clone()
                    .hmac_length(tag)
                    .unwrap()
                    .zero_pad_length(pad)
                    .unwrap();
                let codec = Codec::new("user_id", &settings);
                let check = |num| {
                    let encoded = codec.encode(num);
                    assert_eq!(codec.decode(&encoded), Ok(num), "tag={tag} pad={pad}");
                };
                check(0);
                check(u64::MAX);
                for width in 0..8 {
                    let boundary = 1u64 << (8 * width);
                    check(boundary - 1);
                    check(boundary);
                    for _ in 0..42 {
                        check(rng.random::<u64>() >> (8 * width));
                    }
                }
            }
        }
        let codec = Codec::new("user_id", &config);
        for _ in 0..1000 {
            let num = rng.random();
            assert_eq!(codec.decode_uuid(codec.encode_uuid(num)), Ok(num));
        }
    }

    #[test]
    fn empty_key_is_a_configuration_error() {
        assert_eq!(Config::try_new(b"").err(), Some(ConfigError::EmptyKey));
    }

    #[test]
    #[should_panic(expected = "the master key must not be empty")]
    fn rejects_empty_key() {
        Config::new(b"");
    }

    #[test]
    fn rejects_invalid_lengths() {
        let config = Config::new(&[7; 32]);
        for n in 0..=u8::MAX {
            if !(3..=8).contains(&n) {
                assert_eq!(
                    config.clone().zero_pad_length(n).err(),
                    Some(ConfigError::InvalidZeroPadLength)
                );
            }
            if !(4..=8).contains(&n) {
                assert_eq!(
                    config.clone().hmac_length(n).err(),
                    Some(ConfigError::InvalidMacLength)
                );
            }
        }
    }

    #[test]
    fn rejects_noncanonical_encodings() {
        let config = Config::new(&[7; 32]);
        let codec = Codec::new("user", &config);
        let padded = Codec::new("user", &config.zero_pad_length(8).unwrap());
        assert_eq!(
            codec.decode(&padded.encode(1)),
            Err(Error::InvalidDataLength)
        );
        let extra_zero = codec.encode(1).replace("user_", "user_0");
        assert_eq!(codec.decode(&extra_zero), Err(Error::DecodingFailed));
        for width in [7, 13] {
            let encoded = format!("user_{}", base62::encode(1u128 << (8 * width)));
            assert_eq!(codec.decode(&encoded), Err(Error::InvalidDataLength));
        }
    }

    #[test]
    fn identifiers_are_bound_to_the_key_and_type() {
        let config = Config::new(&[7; 32]);
        let users = Codec::new("user", &config);
        let posts = Codec::new("post", &config);
        let other = Codec::new("user", &Config::new(&[8; 32]));
        let id = users.encode(42);
        let uuid = users.encode_uuid(42);
        assert_eq!(
            posts.decode(&id.replace("user_", "post_")),
            Err(Error::IncorrectMAC)
        );
        assert_eq!(other.decode(&id), Err(Error::IncorrectMAC));
        assert_eq!(posts.decode_uuid(uuid), Err(Error::IncorrectMAC));
        assert_eq!(other.decode_uuid(uuid), Err(Error::IncorrectMAC));
    }
}
