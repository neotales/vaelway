//! Scalar and secret wrapper types used across Vaelway configuration and APIs.

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Secret string wrapper that redacts its value in `Debug`, `Display`, and `Serialize`
/// and zeroes its backing memory on drop.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop, Deserialize)]
#[serde(transparent)]
pub struct SecretString(String);

/// Public serialization marker; never valid as an operational credential.
pub const REDACTED_SENTINEL: &str = "[REDACTED]";

impl SecretString {
    /// Wraps a secret string value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Exposes the underlying secret string slice.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns `true` if the underlying secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the byte length of the underlying secret.
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SecretString")
            .field(&REDACTED_SENTINEL)
            .finish()
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_SENTINEL)
    }
}

impl Serialize for SecretString {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(REDACTED_SENTINEL)
    }
}

/// Human-friendly duration supporting integer milliseconds or strings such as
/// `"500ms"`, `"30s"`, `"2m"`, `"24h"`, and `"7d"`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConfigDuration(pub Duration);

impl ConfigDuration {
    /// Creates a [`ConfigDuration`] from whole milliseconds.
    pub const fn from_millis(ms: u64) -> Self {
        Self(Duration::from_millis(ms))
    }

    /// Creates a [`ConfigDuration`] from whole seconds.
    pub const fn from_secs(secs: u64) -> Self {
        Self(Duration::from_secs(secs))
    }

    /// Returns the wrapped [`Duration`].
    pub const fn as_duration(self) -> Duration {
        self.0
    }
}

impl From<Duration> for ConfigDuration {
    fn from(duration: Duration) -> Self {
        Self(duration)
    }
}

impl From<ConfigDuration> for Duration {
    fn from(value: ConfigDuration) -> Self {
        value.0
    }
}

impl fmt::Display for ConfigDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d = self.0;
        if d.is_zero() {
            return f.write_str("0s");
        }
        if d.subsec_nanos() == 0 {
            let secs = d.as_secs();
            if secs.is_multiple_of(86_400) {
                return write!(f, "{}d", secs / 86_400);
            }
            if secs.is_multiple_of(3_600) {
                return write!(f, "{}h", secs / 3_600);
            }
            if secs.is_multiple_of(60) {
                return write!(f, "{}m", secs / 60);
            }
            return write!(f, "{secs}s");
        }
        write!(f, "{}ms", d.as_millis())
    }
}

impl Serialize for ConfigDuration {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ConfigDuration {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct DurationVisitor;

        impl de::Visitor<'_> for DurationVisitor {
            type Value = ConfigDuration;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(
                    "a non-negative integer (milliseconds) or duration string (e.g. \"30s\", \"500ms\", \"2m\", \"24h\", \"7d\")",
                )
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(ConfigDuration(Duration::from_millis(value)))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                let ms = u64::try_from(value)
                    .map_err(|_| E::custom("duration milliseconds cannot be negative"))?;
                Ok(ConfigDuration(Duration::from_millis(ms)))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                parse_duration_str(value)
                    .map(ConfigDuration)
                    .map_err(E::custom)
            }
        }

        deserializer.deserialize_any(DurationVisitor)
    }
}

fn parse_duration_str(raw: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("duration string cannot be empty".to_owned());
    }

    if let Ok(ms) = s.parse::<u64>() {
        return Ok(Duration::from_millis(ms));
    }

    let split_idx = s
        .find(|c: char| !c.is_ascii_digit() && c != '_')
        .ok_or_else(|| format!("invalid duration '{raw}'"))?;
    let (num_part, unit_part) = s.split_at(split_idx);
    if num_part.is_empty() {
        return Err(format!("missing numeric value in duration '{raw}'"));
    }

    let clean_num: String = num_part.chars().filter(|&c| c != '_').collect();
    let value: u64 = clean_num
        .parse()
        .map_err(|_| format!("invalid duration number in '{raw}'"))?;

    let unit = unit_part.trim().to_ascii_lowercase();
    match unit.as_str() {
        "ms" => Ok(Duration::from_millis(value)),
        "s" => Ok(Duration::from_secs(value)),
        "m" => value
            .checked_mul(60)
            .map(Duration::from_secs)
            .ok_or_else(|| format!("duration overflow in '{raw}'")),
        "h" => value
            .checked_mul(3_600)
            .map(Duration::from_secs)
            .ok_or_else(|| format!("duration overflow in '{raw}'")),
        "d" => value
            .checked_mul(86_400)
            .map(Duration::from_secs)
            .ok_or_else(|| format!("duration overflow in '{raw}'")),
        _ => Err(format!(
            "unsupported duration unit '{unit}' in '{raw}' (expected ms, s, m, h, or d)"
        )),
    }
}

/// Human-friendly byte size supporting integer bytes or strings such as
/// `"512b"`, `"64kib"`, `"10mb"`, and `"1gb"`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConfigByteSize(pub u64);

impl ConfigByteSize {
    /// Creates a [`ConfigByteSize`] from a raw byte count.
    pub const fn from_bytes(bytes: u64) -> Self {
        Self(bytes)
    }

    /// Returns the raw byte count.
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl From<u64> for ConfigByteSize {
    fn from(bytes: u64) -> Self {
        Self(bytes)
    }
}

impl From<ConfigByteSize> for u64 {
    fn from(value: ConfigByteSize) -> Self {
        value.0
    }
}

impl fmt::Display for ConfigByteSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const KIB: u64 = 1_024;
        const MIB: u64 = 1_024 * 1_024;
        const GIB: u64 = 1_024 * 1_024 * 1_024;
        const KB: u64 = 1_000;
        const MB: u64 = 1_000_000;
        const GB: u64 = 1_000_000_000;

        let v = self.0;
        if v == 0 {
            return f.write_str("0b");
        }
        if v.is_multiple_of(GIB) {
            return write!(f, "{}gib", v / GIB);
        }
        if v.is_multiple_of(GB) {
            return write!(f, "{}gb", v / GB);
        }
        if v.is_multiple_of(MIB) {
            return write!(f, "{}mib", v / MIB);
        }
        if v.is_multiple_of(MB) {
            return write!(f, "{}mb", v / MB);
        }
        if v.is_multiple_of(KIB) {
            return write!(f, "{}kib", v / KIB);
        }
        if v.is_multiple_of(KB) {
            return write!(f, "{}kb", v / KB);
        }
        write!(f, "{v}b")
    }
}

impl Serialize for ConfigByteSize {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ConfigByteSize {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ByteSizeVisitor;

        impl de::Visitor<'_> for ByteSizeVisitor {
            type Value = ConfigByteSize;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(
                    "a non-negative integer (bytes) or byte size string (e.g. \"512b\", \"64kib\", \"10mb\", \"1gb\")",
                )
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(ConfigByteSize(value))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                let bytes =
                    u64::try_from(value).map_err(|_| E::custom("byte size cannot be negative"))?;
                Ok(ConfigByteSize(bytes))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                parse_byte_size_str(value)
                    .map(ConfigByteSize)
                    .map_err(E::custom)
            }
        }

        deserializer.deserialize_any(ByteSizeVisitor)
    }
}

fn parse_byte_size_str(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("byte size string cannot be empty".to_owned());
    }

    if let Ok(bytes) = s.parse::<u64>() {
        return Ok(bytes);
    }

    let split_idx = s
        .find(|c: char| !c.is_ascii_digit() && c != '_')
        .ok_or_else(|| format!("invalid byte size '{raw}'"))?;
    let (num_part, unit_part) = s.split_at(split_idx);
    if num_part.is_empty() {
        return Err(format!("missing numeric value in byte size '{raw}'"));
    }

    let clean_num: String = num_part.chars().filter(|&c| c != '_').collect();
    let value: u64 = clean_num
        .parse()
        .map_err(|_| format!("invalid byte size number in '{raw}'"))?;

    let unit = unit_part.trim().to_ascii_lowercase();
    let multiplier: u64 = match unit.as_str() {
        "b" => 1,
        "k" | "kb" => 1_000,
        "kib" => 1_024,
        "m" | "mb" => 1_000_000,
        "mib" => 1_024 * 1_024,
        "g" | "gb" => 1_000_000_000,
        "gib" => 1_024 * 1_024 * 1_024,
        "t" | "tb" => 1_000_000_000_000,
        "tib" => 1_024_u64.pow(4),
        _ => {
            return Err(format!(
                "unsupported byte size unit '{unit}' in '{raw}' (expected b, kb, kib, mb, mib, gb, gib, tb, or tib)"
            ));
        }
    };

    value
        .checked_mul(multiplier)
        .ok_or_else(|| format!("byte size overflow in '{raw}'"))
}
