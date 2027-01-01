//! Native SQL Server values and strict decoders without a TDS transport.
use culprit_model::{
    Counter, Error, Result,
    coverage::UnreadCount,
    error::{ExpectedValue, FoundValue, RefusedAnswer},
};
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

    /// The same row with this value, whether it had the column or not.
    pub(crate) fn with(mut self, name: &str, value: Val) -> Self {
        match self.cols.iter_mut().find(|(key, _)| key.eq_ignore_ascii_case(name)) {
            Some((_, known)) => *known = value,
            None => self.cols.push((name.to_ascii_lowercase(), value)),
        }
        self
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
        self.text_view(name).map(std::borrow::Cow::into_owned)
    }

    /// Keep large text in the native row until a consumer needs to retain it.
    pub(crate) fn text_view(&self, name: &str) -> Option<std::borrow::Cow<'_, str>> {
        use std::borrow::Cow;
        match self.get(name)? {
            Val::Text(v) => Some(Cow::Borrowed(v)),
            Val::Int(v) => Some(Cow::Owned(v.to_string())),
            Val::Float(v) => Some(Cow::Owned(v.to_string())),
            Val::Bool(v) => Some(Cow::Borrowed(if *v { "1" } else { "0" })),
            Val::Bytes(v) => Some(Cow::Owned(hex(v))),
            Val::Null => None,
        }
    }

    pub fn string(&self, name: &str) -> String {
        self.str(name).unwrap_or_default()
    }

    /// Whether there was a value to remove.
    fn remove_value(&mut self, name: &str) -> bool {
        let value = self.cols.iter_mut().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value);
        value.is_some_and(|value| std::mem::replace(value, Val::Null) != Val::Null)
    }

    pub fn column_mut(&mut self, index: usize) -> Option<&mut (String, Val)> {
        self.cols.get_mut(index)
    }
    pub fn columns(&self) -> impl Iterator<Item = (&str, &Val)> {
        self.cols.iter().map(|(n, v)| (n.as_str(), v))
    }
}

/// Why a row couldn't be decoded. A read whose decoder returns this through [`decode_rows`] keeps its other rows when
/// one number is out of range. Anywhere else, `?` turns it into [`invalid_data`].
#[derive(Debug)]
pub enum RowError {
    /// A number of the right type that can't be what the column counts or measures: a negative one, or one that is too
    /// big.
    Count {
        column: String,
        expected: ExpectedValue,
        optional: bool,
    },
    Other(Error),
}
impl RowError {
    /// The same refusal where a missing value would leave the rest of the row without a meaning.
    pub fn required(self) -> Self {
        match self {
            Self::Count { column, expected, .. } => Self::Count { column, expected, optional: false },
            other => other,
        }
    }
}
impl From<Error> for RowError {
    fn from(error: Error) -> Self {
        Self::Other(error)
    }
}
impl From<RowError> for Error {
    fn from(error: RowError) -> Self {
        match error {
            RowError::Count { column, expected, .. } => refused(&column, expected, FoundValue::OutOfRange),
            RowError::Other(error) => error,
        }
    }
}

/// Decode the rows of one read. An optional count that is out of range is missing from its row, and a required one
/// leaves its row out. Both are recorded in `unread` for the source's coverage. Any other failure ends the read.
pub fn decode_rows<'a, T>(
    rows: impl IntoIterator<Item = &'a NativeRow>,
    unread: &mut Vec<UnreadCount>,
    mut decode: impl FnMut(&NativeRow) -> Result<T, RowError>,
) -> Result<Vec<T>> {
    let mut decoded = Vec::new();
    for row in rows {
        match decode_without_unread(row, &mut decode) {
            Ok((value, missing)) => {
                missing.iter().for_each(|column| UnreadCount::record(unread, column, false));
                decoded.push(value);
            }
            Err(RowError::Count { column, .. }) => UnreadCount::record(unread, &column, true),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(decoded)
}

/// The same for one row, with the columns whose number it lacks. This is for a read that decides later which rows it
/// keeps: it passes the columns of those to [`unread_counts`]. Without a required count nothing is left of the read.
pub fn decode_row<T>(
    row: &NativeRow,
    mut decode: impl FnMut(&NativeRow) -> Result<T, RowError>,
) -> Result<(T, Vec<String>)> {
    Ok(decode_without_unread(row, &mut decode)?)
}

/// How many records lack a number, for each column. A record can come from several rows, and counts once.
pub fn unread_counts<'a, C: IntoIterator<Item = &'a String>>(records: impl IntoIterator<Item = C>) -> Vec<UnreadCount> {
    let mut counts = Vec::new();
    for columns in records {
        let columns: std::collections::BTreeSet<_> = columns.into_iter().collect();
        columns.into_iter().for_each(|column| UnreadCount::record(&mut counts, column, false));
    }
    counts
}

/// A count in the error is a required one.
fn decode_without_unread<T>(
    row: &NativeRow,
    decode: &mut impl FnMut(&NativeRow) -> Result<T, RowError>,
) -> Result<(T, Vec<String>), RowError> {
    let mut row = std::borrow::Cow::Borrowed(row);
    let mut missing = Vec::new();
    loop {
        match decode(&row) {
            Ok(value) => return Ok((value, missing)),
            // Each turn removes one more value, so the row runs out of counts to refuse.
            Err(RowError::Count { column, optional: true, .. }) if row.to_mut().remove_value(&column) => {
                missing.push(column);
            }
            // Nothing can be removed here, so asking again would give the same answer.
            Err(error @ RowError::Count { optional: true, .. }) => return Err(Error::from(error).into()),
            Err(error) => return Err(error),
        }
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
/// The same, naming the column and what was wrong with it. Its value never belongs there.
pub fn refused(column: &str, expected: ExpectedValue, found: FoundValue) -> Error {
    invalid_data().with_refused_answer(RefusedAnswer::column(column, expected, found))
}
/// Why a column hasn't the type that a reader expects.
fn mistyped(row: &NativeRow, name: &str, expected: ExpectedValue) -> Error {
    let found = match row.get(name) {
        None => FoundValue::NoColumn,
        Some(Val::Null) => FoundValue::Null,
        Some(_) => FoundValue::OtherType,
    };
    refused(name, expected, found)
}
/// The row of an answer that has exactly one.
pub fn only(rows: &[NativeRow]) -> Result<&NativeRow> {
    match rows {
        [row] => Ok(row),
        _ => {
            let found = u32::try_from(rows.len()).unwrap_or(u32::MAX);
            Err(invalid_data().with_refused_answer(RefusedAnswer::Rows { expected: 1, found }))
        }
    }
}
/// Narrow a native count or bound without wrapping or replacing an invalid value.
pub fn narrow<T>(value: impl TryInto<T>) -> Result<T> {
    value.try_into().map_err(|_| invalid_data())
}

pub fn integer(row: &NativeRow, name: &str) -> culprit_model::Result<i64> {
    signed_integer(row, name).and_then(|value| nonnegative(value, name))
}
fn nonnegative(value: i64, name: &str) -> Result<i64> {
    if value >= 0 { Ok(value) } else { Err(refused(name, ExpectedValue::WholeNumber, FoundValue::OutOfRange)) }
}
pub fn signed_integer(row: &NativeRow, name: &str) -> culprit_model::Result<i64> {
    match row.get(name) {
        Some(Val::Int(value)) => Ok(*value),
        _ => Err(mistyped(row, name, ExpectedValue::WholeNumber)),
    }
}
pub fn optional_signed_integer(row: &NativeRow, name: &str) -> Result<Option<i64>> {
    match row.get(name) {
        Some(Val::Null) => Ok(None),
        Some(Val::Int(value)) => Ok(Some(*value)),
        _ => Err(mistyped(row, name, ExpectedValue::WholeNumber)),
    }
}
pub fn optional_integer(row: &NativeRow, name: &str) -> Result<Option<i64>> {
    optional_signed_integer(row, name)?.map(|value| nonnegative(value, name)).transpose()
}
pub(crate) fn count(row: &NativeRow, name: &str) -> Result<Counter, RowError> {
    in_range(signed_integer(row, name)?, name, false)
}
pub(crate) fn optional_count(row: &NativeRow, name: &str) -> Result<Option<Counter>, RowError> {
    optional_signed_integer(row, name)?.map(|value| in_range(value, name, true)).transpose()
}
/// A native code or ID, or another number with a narrower range than a count. Out of range, it isn't what the reader
/// thinks it is, so it ends the read.
pub(crate) fn code<T: TryFrom<i64>>(row: &NativeRow, name: &str) -> Result<T> {
    let value = signed_integer(row, name)?;
    T::try_from(value).map_err(|_| refused(name, ExpectedValue::WholeNumber, FoundValue::OutOfRange))
}
/// The same for a number that can be missing. Out of range, it is, by the same rule as a count.
pub(crate) fn optional_code<T: TryFrom<i64>>(row: &NativeRow, name: &str) -> Result<Option<T>, RowError> {
    let code = |value| T::try_from(value).map_err(|_| out_of_range(name, ExpectedValue::WholeNumber, true));
    optional_signed_integer(row, name)?.map(code).transpose()
}
/// An ID that can be missing. Out of range it doesn't count as missing, because a missing one often has a meaning of its
/// own, for example that nobody blocks a request. So it ends the read like any other ID.
pub(crate) fn optional_number_id<T: TryFrom<i64>>(row: &NativeRow, name: &str) -> Result<Option<T>> {
    Ok(optional_code(row, name)?)
}
fn in_range(value: impl TryInto<u64>, name: &str, optional: bool) -> Result<Counter, RowError> {
    value.try_into().map(Counter::new).map_err(|_| out_of_range(name, ExpectedValue::WholeNumber, optional))
}
pub(crate) fn out_of_range(name: &str, expected: ExpectedValue, optional: bool) -> RowError {
    RowError::Count { column: name.into(), expected, optional }
}

/// A count that the server sends as text: a JSON member, or a sum wider than the driver's integers.
pub(crate) fn optional_text_count(row: &NativeRow, name: &str) -> Result<Option<Counter>, RowError> {
    let Some(value) = optional_text(row, name)? else { return Ok(None) };
    let digits = value.strip_prefix('-').unwrap_or(&value);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(refused(name, ExpectedValue::WholeNumber, FoundValue::OtherValue).into());
    }
    Counter::from_native_decimal(&value).map(Some).ok_or_else(|| out_of_range(name, ExpectedValue::WholeNumber, true))
}

/// A `bigint` as SQL Server writes it: no plus sign, no leading zero.
pub(crate) fn is_bigint(value: &str) -> bool {
    value.parse::<i64>().is_ok_and(|number| number.to_string() == value)
}
/// An address of a task, worker or lock owner: eight bytes in hexadecimal, without `0x`.
pub(crate) fn is_address(value: &str) -> bool {
    value.len() == 16 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}
/// An address other than zero.
pub(crate) fn is_nonzero_address(value: &str) -> bool {
    is_address(value) && value.bytes().any(|byte| byte != b'0')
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
    Ok(optional_integer(row, name)?.map(|value| value.to_string()))
}
pub fn optional_boolean(row: &NativeRow, name: &str) -> Result<Option<bool>> {
    match row.get(name) {
        Some(Val::Null) => Ok(None),
        Some(Val::Bool(value)) => Ok(Some(*value)),
        Some(Val::Int(0)) => Ok(Some(false)),
        Some(Val::Int(1)) => Ok(Some(true)),
        Some(Val::Int(_)) => Err(refused(name, ExpectedValue::Flag, FoundValue::OutOfRange)),
        _ => Err(mistyped(row, name, ExpectedValue::Flag)),
    }
}
pub fn boolean(row: &NativeRow, name: &str) -> Result<bool> {
    optional_boolean(row, name)?.ok_or_else(|| refused(name, ExpectedValue::Flag, FoundValue::Null))
}
pub fn text(row: &NativeRow, name: &str) -> culprit_model::Result<String> {
    match row.str(name) {
        Some(value) if !value.is_empty() => Ok(value),
        Some(_) => Err(refused(name, ExpectedValue::Text, FoundValue::OtherValue)),
        None => Err(mistyped(row, name, ExpectedValue::Text)),
    }
}
/// A text of one form, such as an ID or a time.
fn optional_form(
    row: &NativeRow,
    name: &str,
    expected: ExpectedValue,
    parse: impl FnOnce(&str) -> Option<String>,
) -> Result<Option<String>> {
    match row.get(name) {
        Some(Val::Null) => Ok(None),
        Some(Val::Text(value)) => parse(value).map(Some).ok_or_else(|| refused(name, expected, FoundValue::OtherValue)),
        _ => Err(mistyped(row, name, expected)),
    }
}
pub fn optional_text(row: &NativeRow, name: &str) -> Result<Option<String>> {
    optional_form(row, name, ExpectedValue::Text, |value| Some(value.into()))
}
/// An ID other than zero.
pub fn optional_id(row: &NativeRow, name: &str) -> Result<Option<String>> {
    optional_form(row, name, ExpectedValue::Id, |id| crate::authority::native_guid(id).then(|| id.into()))
}
pub fn id(row: &NativeRow, name: &str) -> Result<String> {
    optional_id(row, name)?.ok_or_else(|| refused(name, ExpectedValue::Id, FoundValue::Null))
}
/// A UTC moment, written as every reader writes it.
pub fn optional_time(row: &NativeRow, name: &str) -> Result<Option<String>> {
    optional_form(row, name, ExpectedValue::Time, |at| culprit_model::time::canonical_time(at).ok())
}
pub fn time(row: &NativeRow, name: &str) -> Result<String> {
    optional_time(row, name)?.ok_or_else(|| refused(name, ExpectedValue::Time, FoundValue::Null))
}
/// A moment of the server's own clock. Its offset stays unknown.
pub fn optional_local_time(row: &NativeRow, name: &str) -> Result<Option<String>> {
    optional_form(row, name, ExpectedValue::Time, |at| crate::sql_time::native_time(at).ok())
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
        Some(_) => Err(refused(name, ExpectedValue::Text, FoundValue::OtherValue)),
    }
}

pub fn required_nonnegative_number(row: &NativeRow, name: &str) -> Result<f64, RowError> {
    match optional_nonnegative_number(row, name) {
        Ok(value) => value.ok_or_else(|| refused(name, ExpectedValue::Number, FoundValue::Null).into()),
        Err(RowError::Count { column, expected, .. }) => Err(RowError::Count { column, expected, optional: false }),
        Err(error) => Err(error),
    }
}
/// A measured number that can have a fraction. The same rule as for a count applies to it.
pub fn optional_nonnegative_number(row: &NativeRow, name: &str) -> Result<Option<f64>, RowError> {
    match row.get(name) {
        Some(Val::Null) => Ok(None),
        Some(Val::Int(value)) if *value >= 0 => Ok(Some(*value as f64)),
        Some(Val::Float(value)) if value.is_finite() && *value >= 0.0 => Ok(Some(*value)),
        Some(Val::Int(_) | Val::Float(_)) => Err(out_of_range(name, ExpectedValue::Number, true)),
        _ => Err(mistyped(row, name, ExpectedValue::Number).into()),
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

/// For the tests of the reads: what a coverage says about a column whose number these records lack.
#[cfg(test)]
pub(crate) fn lacks(column: &str, rows: u32) -> UnreadCount {
    UnreadCount { column: column.into(), rows, rows_left_out: false }
}
/// Whether a refused read says which column it was.
#[cfg(test)]
pub(crate) fn names(refused: &Error, column: &str) -> bool {
    refused.refused_answer().is_some_and(|answer| {
        *answer == RefusedAnswer::column(column, ExpectedValue::WholeNumber, FoundValue::OutOfRange)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_says_which_of_its_numbers_were_out_of_range_and_a_required_one_ends_the_read() {
        let row = NativeRow::of(&[("a", Val::Int(-1)), ("b", Val::Int(2)), ("c", Val::Int(-3))]);
        let optional =
            |row: &NativeRow| Ok([optional_count(row, "a")?, optional_count(row, "b")?, optional_count(row, "c")?]);
        let (read, columns) = decode_row(&row, optional).unwrap();
        assert_eq!((read, columns), ([None, Some(Counter::new(2)), None], vec!["a".to_owned(), "c".to_owned()]));
        assert!(names(&decode_row(&row, |row| count(row, "c")).unwrap_err(), "c"));
        assert!(names(&decode_row(&row, |row| Ok(optional_number_id::<u32>(row, "a")?)).unwrap_err(), "a"));
        assert_eq!(optional_number_id::<u32>(&row, "b").unwrap(), Some(2));
    }

    #[test]
    fn a_record_counts_once_for_a_column_even_if_several_of_its_rows_lack_it() {
        let columns = |names: &[&str]| names.iter().map(|name| name.to_string()).collect::<Vec<_>>();
        let records = [columns(&["a", "b", "a"]), columns(&[]), columns(&["a"])];
        assert_eq!(unread_counts(&records), [lacks("a", 2), lacks("b", 1)]);
        assert_eq!(unread_counts([records.iter().flatten()]), [lacks("a", 1), lacks("b", 1)]);
        assert!(unread_counts([columns(&[]).iter()]).is_empty());
    }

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
    fn one_count_out_of_range_costs_its_value_or_its_row_and_never_the_read() {
        let row = |optional, required, text: &str| {
            NativeRow::of(&[
                ("optional", optional),
                ("required", required),
                ("text", Val::Text(text.into())),
                ("id", Val::Int(7)),
            ])
        };
        let decode = |row: &NativeRow| -> Result<_, RowError> {
            let counts = (optional_count(row, "optional")?, count(row, "required")?, optional_text_count(row, "text")?);
            integer(row, "id")?;
            Ok((counts.0.map(Counter::get), counts.1.get(), counts.2.map(Counter::get)))
        };
        let unread = |column: &str, rows, rows_left_out| UnreadCount { column: column.into(), rows, rows_left_out };
        let rows = [
            row(Val::Int(-1), Val::Int(1), "-1"),
            row(Val::Int(2), Val::Int(-1), "2"),
            row(Val::Int(-3), Val::Int(3), "18446744073709551616"),
            row(Val::Int(-4), Val::Int(-4), "-4"),
            row(Val::Null, Val::Int(0), "18446744073709551615"),
        ];
        let mut found = Vec::new();
        let decoded = decode_rows(&rows, &mut found, decode).unwrap();
        assert_eq!(decoded, [(None, 1, None), (None, 3, None), (None, 0, Some(u64::MAX))]);
        assert_eq!(found, [unread("optional", 2, false), unread("text", 2, false), unread("required", 2, true)]);

        // Our SQL and our reader disagree about these, so the whole read fails.
        for (name, value) in [
            ("optional", Val::Text("1".into())),
            ("required", Val::Null),
            ("text", Val::Text("1.5".into())),
            ("text", Val::Text("-".into())),
            ("text", Val::Int(1)),
            ("id", Val::Int(-7)),
        ] {
            let broken = replace(&rows[4], &[(name, value)]);
            let error = decode_rows([&broken], &mut Vec::new(), decode).unwrap_err();
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage, "{name}");
        }
        let error = Error::from(decode(&rows[0]).unwrap_err());
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
    }

    #[test]
    fn a_negative_number_is_refused_as_a_count_and_never_becomes_a_huge_one() {
        let row = NativeRow::of(&[("rows", Val::Int(-1)), ("most", Val::Int(i64::MAX))]);
        let refused = |result: Result<Option<Counter>, RowError>| match result {
            Err(RowError::Count { column, optional, .. }) => Some((column, optional)),
            _ => None,
        };
        assert_eq!(refused(count(&row, "rows").map(Some)), Some(("rows".into(), false)));
        assert_eq!(refused(optional_count(&row, "rows")), Some(("rows".into(), true)));
        assert!(optional_counter(&row, "rows").is_err_and(|error| error.detail == invalid_data().detail));
        assert_eq!(count(&row, "most").unwrap(), Counter::new(i64::MAX as u64));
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
            let error = Error::from(optional_nonnegative_number(&row, name).unwrap_err());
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

    #[test]
    fn a_refused_column_is_named_with_what_was_expected_and_what_came_but_without_its_value() {
        use {ExpectedValue as E, FoundValue as F};
        type Read = fn(&NativeRow) -> Result<()>;
        let whole: [Read; 7] = [
            |row| integer(row, "it").map(drop),
            |row| signed_integer(row, "it").map(drop),
            |row| optional_integer(row, "it").map(drop),
            |row| Ok(count(row, "it").map(drop)?),
            |row| Ok(optional_count(row, "it").map(drop)?),
            |row| Ok(optional_code::<u8>(row, "it").map(drop)?),
            |row| code::<u8>(row, "it").map(drop),
        ];
        let numbers: [Read; 2] = [
            |row| Ok(required_nonnegative_number(row, "it").map(drop)?),
            |row| Ok(optional_nonnegative_number(row, "it").map(drop)?),
        ];
        let flags: [Read; 2] = [|row| boolean(row, "it").map(drop), |row| optional_boolean(row, "it").map(drop)];
        let texts: [Read; 2] = [|row| text(row, "it").map(drop), |row| optional_text(row, "it").map(drop)];
        let ids: [Read; 2] = [|row| id(row, "it").map(drop), |row| optional_id(row, "it").map(drop)];
        let times: [Read; 3] = [
            |row| time(row, "it").map(drop),
            |row| optional_time(row, "it").map(drop),
            |row| optional_local_time(row, "it").map(drop),
        ];
        let digits: Read = |row| Ok(optional_text_count(row, "it").map(drop)?);
        let access: Read = |row| database_writable_field(row, "it").map(drop);
        let found = |read: Read, value: Option<Val>| {
            let row = NativeRow::new(value.into_iter().map(|value| ("it", value)));
            let Err(error) = read(&row) else { return None };
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
            let Some(RefusedAnswer::Column { column, expected, found }) = error.refused_answer() else {
                panic!("the column isn't named: {error:?}")
            };
            assert_eq!(column, "it");
            assert!(!serde_json::to_string(&error).unwrap().contains("canary"));
            Some((*expected, *found))
        };
        let text = |value: &str| Some(Val::Text(value.into()));
        for (expected, reads) in
            [(E::WholeNumber, &whole[..]), (E::Number, &numbers), (E::Flag, &flags), (E::Id, &ids), (E::Time, &times)]
        {
            for &read in reads {
                assert_eq!(found(read, None), Some((expected, F::NoColumn)));
                assert_eq!(found(read, Some(Val::Bytes(vec![7]))), Some((expected, F::OtherType)));
            }
        }
        // Only where a value is required does NULL end the read.
        for (read, expected) in [
            (whole[0], Some(E::WholeNumber)),
            (whole[1], Some(E::WholeNumber)),
            (whole[2], None),
            (whole[3], Some(E::WholeNumber)),
            (whole[4], None),
            (whole[5], None),
            (whole[6], Some(E::WholeNumber)),
            (numbers[0], Some(E::Number)),
            (numbers[1], None),
            (flags[0], Some(E::Flag)),
            (flags[1], None),
            (texts[0], Some(E::Text)),
            (texts[1], None),
            (ids[0], Some(E::Id)),
            (ids[1], None),
            (times[0], Some(E::Time)),
            (times[1], None),
            (times[2], None),
            (digits, None),
            (access, None),
        ] {
            assert_eq!(found(read, Some(Val::Null)), expected.map(|expected| (expected, F::Null)));
        }
        for (read, value, expected) in [
            (whole[0], Val::Int(-1), E::WholeNumber),
            (whole[2], Val::Int(-1), E::WholeNumber),
            (whole[3], Val::Int(-1), E::WholeNumber),
            (whole[4], Val::Int(-1), E::WholeNumber),
            (whole[5], Val::Int(-1), E::WholeNumber),
            (whole[5], Val::Int(256), E::WholeNumber),
            (whole[6], Val::Int(256), E::WholeNumber),
            (digits, Val::Text("-1".into()), E::WholeNumber),
            (numbers[1], Val::Int(-1), E::Number),
            (numbers[1], Val::Float(-0.5), E::Number),
            (numbers[0], Val::Float(f64::NAN), E::Number),
            (flags[0], Val::Int(2), E::Flag),
            (flags[1], Val::Int(-1), E::Flag),
        ] {
            assert_eq!(found(read, Some(value)), Some((expected, F::OutOfRange)));
        }
        for (read, value) in [
            (whole[0], Val::Int(0)),
            (whole[1], Val::Int(-1)),
            (whole[5], Val::Int(0)),
            (whole[5], Val::Int(255)),
            (numbers[0], Val::Float(0.0)),
            (ids[0], Val::Text("91487244-730d-4b83-8e49-d482241c7288".into())),
            (times[0], Val::Text("2020-01-01T06:02:00Z".into())),
            (times[2], Val::Text("2020-01-01T06:02:00".into())),
            (access, Val::Text("READ_ONLY".into())),
        ] {
            assert_eq!(found(read, Some(value)), None);
        }
        for (reads, expected) in
            [(&ids[..], E::Id), (&times, E::Time), (&[digits], E::WholeNumber), (&[access], E::Text)]
        {
            for &read in reads {
                assert_eq!(found(read, text("canary")), Some((expected, F::OtherValue)));
            }
        }
        assert_eq!(found(ids[0], text("00000000-0000-0000-0000-000000000000")), Some((E::Id, F::OtherValue)));
        assert_eq!(found(texts[0], text("")), Some((E::Text, F::OtherValue)));
    }

    #[test]
    fn an_answer_with_another_number_of_rows_says_how_many_came() {
        let row = NativeRow::of(&[("it", Val::Int(7))]);
        assert_eq!(integer(only(std::slice::from_ref(&row)).unwrap(), "it").unwrap(), 7);
        for found in [0, 2] {
            let error = only(&vec![row.clone(); found as usize]).unwrap_err();
            assert_eq!(error.refused_answer(), Some(&RefusedAnswer::Rows { expected: 1, found }));
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
        }
    }
}
