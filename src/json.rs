//! A JSON value and writer.
//!
//! Object keys keep insertion order, so output is stable between runs.

use std::fmt;

/// A JSON value.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    /// `null`
    Null,
    /// `true` or `false`
    Bool(bool),
    /// A signed integer.
    Int(i64),
    /// An unsigned integer.
    UInt(u64),
    /// A float. Non-finite values are written as `null`.
    Float(f64),
    /// A string.
    Str(String),
    /// An array.
    Array(Vec<Json>),
    /// An object, in insertion order.
    Object(Vec<(String, Json)>),
}

impl Json {
    /// An empty object to be filled with [`Json::with`].
    pub fn object() -> Self {
        Json::Object(Vec::new())
    }
    /// Adds a field to an object. Any other value is returned unchanged.
    #[must_use]
    pub fn with(mut self, key: &str, value: impl Into<Json>) -> Self {
        if let Json::Object(fields) = &mut self {
            fields.push((key.to_owned(), value.into()));
        }
        self
    }
    /// Writes the value with two-space indentation.
    pub fn pretty(&self) -> String {
        format!("{self:#}")
    }
}

macro_rules! from {
    ($($ty:ty => $variant:ident $(as $cast:ty)?;)*) => {$(
        impl From<$ty> for Json {
            fn from(v: $ty) -> Self { Json::$variant(v $(as $cast)?) }
        }
    )*};
}
from! {
    bool => Bool;
    u8 => UInt as u64; u16 => UInt as u64; u32 => UInt as u64; u64 => UInt; usize => UInt as u64;
    i8 => Int as i64; i16 => Int as i64; i32 => Int as i64; i64 => Int;
    f64 => Float; String => Str;
}
impl From<&str> for Json {
    fn from(v: &str) -> Self {
        Json::Str(v.to_owned())
    }
}
impl<T: Into<Json>> From<Option<T>> for Json {
    fn from(v: Option<T>) -> Self {
        v.map_or(Json::Null, Into::into)
    }
}
impl<T: Into<Json>> From<Vec<T>> for Json {
    fn from(v: Vec<T>) -> Self {
        Json::Array(v.into_iter().map(Into::into).collect())
    }
}
impl<T: Into<Json>> FromIterator<T> for Json {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Json::Array(iter.into_iter().map(Into::into).collect())
    }
}

fn string(f: &mut fmt::Formatter<'_>, s: &str) -> fmt::Result {
    use fmt::Write;
    f.write_char('"')?;
    for c in s.chars() {
        match c {
            '"' => f.write_str("\\\"")?,
            '\\' => f.write_str("\\\\")?,
            '\n' => f.write_str("\\n")?,
            '\r' => f.write_str("\\r")?,
            '\t' => f.write_str("\\t")?,
            c if crate::text::is_unsafe(c) => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    write!(f, "\\u{unit:04x}")?;
                }
            }
            c => f.write_char(c)?,
        }
    }
    f.write_char('"')
}

impl Json {
    fn write(&self, f: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
        let pretty = f.alternate();
        let line = |f: &mut fmt::Formatter<'_>, depth: usize| {
            if pretty {
                write!(f, "\n{:1$}", "", depth * 2)
            } else {
                Ok(())
            }
        };
        match self {
            Json::Null => f.write_str("null"),
            Json::Bool(v) => write!(f, "{v}"),
            Json::Int(v) => write!(f, "{v}"),
            Json::UInt(v) => write!(f, "{v}"),
            Json::Float(v) if v.is_finite() => write!(f, "{v:?}"),
            Json::Float(_) => f.write_str("null"),
            Json::Str(v) => string(f, v),
            Json::Array(v) if v.is_empty() => f.write_str("[]"),
            Json::Object(v) if v.is_empty() => f.write_str("{}"),
            Json::Array(v) => {
                f.write_str("[")?;
                for (i, item) in v.iter().enumerate() {
                    if i > 0 {
                        f.write_str(",")?;
                    }
                    line(f, depth + 1)?;
                    item.write(f, depth + 1)?;
                }
                line(f, depth)?;
                f.write_str("]")
            }
            Json::Object(v) => {
                f.write_str("{")?;
                for (i, (key, item)) in v.iter().enumerate() {
                    if i > 0 {
                        f.write_str(",")?;
                    }
                    line(f, depth + 1)?;
                    string(f, key)?;
                    f.write_str(if pretty { ": " } else { ":" })?;
                    item.write(f, depth + 1)?;
                }
                line(f, depth)?;
                f.write_str("}")
            }
        }
    }
}

/// Compact with `{}`, indented with `{:#}`.
impl fmt::Display for Json {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write(f, 0)
    }
}
