//! Native SQL Server values and strict decoders without a TDS transport.
use culprit_model::{Error, Result};
use culprit_protocol::CollectionStop;

#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    Bool(bool),
    Bytes(Vec<u8>),
}

/// One result row, addressable by case-insensitive column name.
#[derive(Clone, Debug, Default)]
pub struct NativeRow {
    cols: Vec<(String, Val)>,
}

impl NativeRow {
    /// The same byte charge applies to native delivery, retained pages and population batches.
    pub fn value_bytes(&self) -> usize {
        self.columns().fold(0usize, |total, (_, value)| {
            total.saturating_add(match value {
                Val::Text(value) => value.len(),
                Val::Bytes(value) => value.len(),
                _ => 16,
            })
        })
    }

    pub fn new(columns: impl IntoIterator<Item = (impl AsRef<str>, Val)>) -> Self {
        Self { cols: columns.into_iter().map(|(name, value)| (name.as_ref().to_ascii_lowercase(), value)).collect() }
    }

    pub fn of(columns: &[(&str, Val)]) -> Self {
        Self::new(columns.iter().map(|(name, value)| (*name, value.clone())))
    }

    pub fn retain_columns(&mut self, mut keep: impl FnMut(&str) -> bool) {
        self.cols.retain(|(name, _)| keep(name));
    }

    pub(crate) fn get(&self, name: &str) -> Option<&Val> {
        self.cols.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value)
    }

    pub fn f64(&self, name: &str) -> Option<f64> {
        match self.get(name)? {
            Val::Int(v) => Some(*v as f64),
            Val::Float(v) => Some(*v),
            Val::Bool(v) => Some(if *v { 1.0 } else { 0.0 }),
            Val::Text(v) => v.trim().parse().ok(),
            Val::Null | Val::Bytes(_) => None,
        }
    }

    pub fn str(&self, name: &str) -> Option<String> {
        match self.get(name)? {
            Val::Text(v) => Some(v.clone()),
            Val::Int(v) => Some(v.to_string()),
            Val::Float(v) => Some(v.to_string()),
            Val::Bool(v) => Some(if *v { "1".into() } else { "0".into() }),
            Val::Bytes(v) => Some(hex(v)),
            Val::Null => None,
        }
    }

    pub fn string(&self, name: &str) -> String {
        self.str(name).unwrap_or_default()
    }

    pub fn column_mut(&mut self, index: usize) -> Option<&mut (String, Val)> {
        self.cols.get_mut(index)
    }
    pub fn columns(&self) -> impl Iterator<Item = (&str, &Val)> {
        self.cols.iter().map(|(n, v)| (n.as_str(), v))
    }
}

pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for b in bytes {
        out.push_str(&format!("{b:02X}"));
    }
    out
}

pub fn invalid_data() -> Error {
    Error::new(culprit_model::ErrorCode::QueryFailed, culprit_model::t!("collection.invalid_source"))
        .with_detail(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::InvalidPage))
}
/// Narrow a native count or bound without wrapping or replacing an invalid value.
pub fn narrow<T>(value: impl TryInto<T>) -> Result<T> {
    value.try_into().map_err(|_| invalid_data())
}

pub fn integer(row: &NativeRow, name: &str) -> culprit_model::Result<i64> {
    signed_integer(row, name).and_then(|value| if value >= 0 { Ok(value) } else { Err(invalid_data()) })
}
pub fn signed_integer(row: &NativeRow, name: &str) -> culprit_model::Result<i64> {
    match row.get(name) {
        Some(Val::Int(value)) => Ok(*value),
        _ => Err(invalid_data()),
    }
}
pub fn optional_signed_integer(row: &NativeRow, name: &str) -> Result<Option<i64>> {
    match row.get(name) {
        Some(Val::Null) => Ok(None),
        Some(Val::Int(value)) => Ok(Some(*value)),
        _ => Err(invalid_data()),
    }
}
pub fn optional_integer(row: &NativeRow, name: &str) -> Result<Option<i64>> {
    match optional_signed_integer(row, name)? {
        Some(value) if value < 0 => Err(invalid_data()),
        value => Ok(value),
    }
}
pub(crate) fn count(row: &NativeRow, name: &str) -> Result<culprit_model::Counter> {
    Ok(culprit_model::Counter::new(integer(row, name)? as u64))
}
pub(crate) fn optional_count(row: &NativeRow, name: &str) -> Result<Option<culprit_model::Counter>> {
    Ok(optional_integer(row, name)?.map(|value| culprit_model::Counter::new(value as u64)))
}

/// A count that the server sends as text: a JSON member, or a sum wider than the driver's integers.
pub(crate) fn optional_text_count(row: &NativeRow, name: &str) -> Result<Option<culprit_model::Counter>> {
    let value = optional_text(row, name)?;
    value.map(|value| culprit_model::Counter::from_native_decimal(&value).ok_or_else(invalid_data)).transpose()
}

/// Whether a native reading is a count. A provider may pad it with zeros, which [`culprit_model::Counter`]'s wire doesn't.
pub(crate) fn valid_counter(value: &str) -> bool {
    culprit_model::Counter::from_native_decimal(value).is_some()
}

/// Whether a saved count is one that a `bigint` column can hold.
pub(crate) fn fits_bigint(value: Option<culprit_model::Counter>) -> bool {
    value.is_none_or(|value| i64::try_from(value.get()).is_ok())
}
pub fn optional_counter(row: &NativeRow, name: &str) -> Result<Option<String>> {
    Ok(optional_count(row, name)?.map(String::from))
}
pub fn optional_boolean(row: &NativeRow, name: &str) -> Result<Option<bool>> {
    match row.get(name) {
        Some(Val::Null) => Ok(None),
        Some(Val::Bool(value)) => Ok(Some(*value)),
        Some(Val::Int(0)) => Ok(Some(false)),
        Some(Val::Int(1)) => Ok(Some(true)),
        _ => Err(invalid_data()),
    }
}
pub fn boolean(row: &NativeRow, name: &str) -> Result<bool> {
    optional_boolean(row, name)?.ok_or_else(invalid_data)
}
pub fn text(row: &NativeRow, name: &str) -> culprit_model::Result<String> {
    row.str(name).filter(|value| !value.is_empty()).ok_or_else(invalid_data)
}
pub fn optional_text(row: &NativeRow, name: &str) -> Result<Option<String>> {
    match row.get(name) {
        Some(Val::Null) => Ok(None),
        Some(Val::Text(value)) => Ok(Some(value.clone())),
        _ => Err(invalid_data()),
    }
}
pub fn require_primary(writable: Option<bool>) -> Result<()> {
    if writable == Some(true) {
        Ok(())
    } else {
        Err(Error::new(culprit_model::ErrorCode::Unsupported, culprit_model::t!("collection.azure_sql_primary_only")))
    }
}

pub fn database_writable(row: &NativeRow) -> Result<Option<bool>> {
    database_writable_field(row, "updateability")
}

pub fn database_writable_field(row: &NativeRow, name: &str) -> Result<Option<bool>> {
    match row.str(name).as_deref() {
        Some("READ_WRITE") => Ok(Some(true)),
        Some("READ_ONLY") => Ok(Some(false)),
        None => Ok(None),
        _ => Err(invalid_data()),
    }
}

pub fn required_nonnegative_number(row: &NativeRow, name: &str) -> Result<f64> {
    optional_nonnegative_number(row, name)?.ok_or_else(invalid_data)
}
pub fn optional_nonnegative_number(row: &NativeRow, name: &str) -> Result<Option<f64>> {
    match row.get(name) {
        Some(Val::Null) => Ok(None),
        Some(Val::Int(value)) if *value >= 0 => Ok(Some(*value as f64)),
        Some(Val::Float(value)) if value.is_finite() && *value >= 0.0 => Ok(Some(*value)),
        _ => Err(invalid_data()),
    }
}

/// Preserve native projection order and types when a scripted row changes a subset of columns.
#[cfg(any(test, feature = "native-test-support"))]
pub fn replace(row: &NativeRow, values: &[(&str, Val)]) -> NativeRow {
    NativeRow::new(row.columns().map(|(name, original)| {
        let replacement = values.iter().find(|(key, _)| *key == name).map(|(_, value)| value);
        (name, replacement.unwrap_or(original).clone())
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_narrowing_preserves_edges_and_missing_values_without_wrapping() {
        assert_eq!(narrow::<u16>(i64::from(u16::MAX)).unwrap(), u16::MAX);
        assert!(narrow::<u16>(i64::from(u16::MAX) + 1).is_err());
        assert!(narrow::<u16>(-1_i64).is_err());
        assert_eq!(narrow::<i8>(i64::from(i8::MIN)).unwrap(), i8::MIN);
        assert!(narrow::<i8>(i64::from(i8::MIN) - 1).is_err());
        assert_eq!(None::<i64>.map(narrow::<u16>).transpose().unwrap(), None);
        let overflow = Some(i64::MAX);
        assert!(overflow.map(narrow::<u16>).transpose().is_err());
    }

    #[test]
    fn native_numbers_do_not_coerce_text_or_missing_fields_to_zero() {
        let row = NativeRow::of(&[
            ("Measured", Val::Int(0)),
            ("unavailable", Val::Null),
            ("text", Val::Text("0".into())),
            ("negative", Val::Int(-1)),
            ("nan", Val::Float(f64::NAN)),
            ("overflow", Val::Float(f64::INFINITY)),
        ]);
        assert_eq!(optional_nonnegative_number(&row, "measured").unwrap(), Some(0.0));
        assert_eq!(optional_nonnegative_number(&row, "unavailable").unwrap(), None);
        for name in ["absent", "text", "negative", "nan", "overflow"] {
            let error = optional_nonnegative_number(&row, name).unwrap_err();
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage, "{name}");
        }
    }

    #[test]
    fn native_bit_decoder_keeps_unknown_but_refuses_non_bits() {
        let row = NativeRow::of(&[
            ("off", Val::Int(0)),
            ("on", Val::Bool(true)),
            ("unknown", Val::Null),
            ("bad", Val::Int(2)),
        ]);
        assert_eq!(optional_boolean(&row, "off").unwrap(), Some(false));
        assert_eq!(optional_boolean(&row, "on").unwrap(), Some(true));
        assert_eq!(optional_boolean(&row, "unknown").unwrap(), None);
        assert!(boolean(&row, "unknown").is_err());
        assert!(optional_boolean(&row, "bad").is_err());
    }
}
