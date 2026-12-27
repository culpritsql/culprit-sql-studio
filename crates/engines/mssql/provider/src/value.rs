use chrono::{NaiveDate, TimeDelta};
use tiberius::time::{Date, DateTime, DateTime2, DateTimeOffset, SmallDateTime, Time};
use tiberius::{ColumnData, Row};

pub(crate) use culprit_mssql_knowledge::row::{NativeRow as Rec, Val, hex};

/// Convert once at the TDS boundary. Readers and fixtures share the engine's driver-independent record.
pub(crate) fn from_tds(row: &Row) -> Rec {
    Rec::new(row.cells().map(|(column, data)| (column.name(), to_val(data))))
}

/// The stream owns its rows. Copy the names while they are accessible, then move out the buffers.
/// Starting from the paired cells preserves the same column order and length as the borrowed reader.
pub(crate) fn from_owned_tds(row: Row) -> Rec {
    let mut record = Rec::new(row.cells().map(|(column, _)| (column.name(), Val::Null)));
    for (index, data) in row.into_iter().enumerate() {
        let Some((_, cell)) = record.column_mut(index) else { break };
        *cell = match data {
            ColumnData::String(Some(text)) => Val::Text(text.into_owned()),
            ColumnData::Xml(Some(xml)) => Val::Text(xml.into_owned().into_string()),
            ColumnData::Binary(Some(bytes)) => Val::Bytes(bytes.into_owned()),
            other => to_val(&other),
        };
    }
    record
}

fn to_val(data: &ColumnData<'_>) -> Val {
    match data {
        ColumnData::U8(v) => v.map_or(Val::Null, |v| Val::Int(v.into())),
        ColumnData::I16(v) => v.map_or(Val::Null, |v| Val::Int(v.into())),
        ColumnData::I32(v) => v.map_or(Val::Null, |v| Val::Int(v.into())),
        ColumnData::I64(v) => v.map_or(Val::Null, Val::Int),
        ColumnData::F32(v) => v.map_or(Val::Null, |v| Val::Float(v.into())),
        ColumnData::F64(v) => v.map_or(Val::Null, Val::Float),
        ColumnData::Bit(v) => v.map_or(Val::Null, Val::Bool),
        ColumnData::String(v) => v.as_ref().map_or(Val::Null, |v| Val::Text(v.to_string())),
        ColumnData::Guid(v) => v.map_or(Val::Null, |v| Val::Text(v.to_string())),
        ColumnData::Binary(v) => v.as_ref().map_or(Val::Null, |v| Val::Bytes(v.to_vec())),
        ColumnData::Numeric(v) => v.map_or(Val::Null, |v| Val::Float(numeric_to_f64(v))),
        ColumnData::Xml(v) => v.as_ref().map_or(Val::Null, |v| Val::Text(v.to_string())),
        ColumnData::DateTime(v) => v.map_or(Val::Null, |v| Val::Text(datetime_iso(v))),
        ColumnData::SmallDateTime(v) => v.map_or(Val::Null, |v| Val::Text(small_datetime_iso(v))),
        ColumnData::Time(v) => v.map_or(Val::Null, |v| Val::Text(time_iso(v))),
        ColumnData::Date(v) => v.map_or(Val::Null, |v| Val::Text(date_iso(v))),
        ColumnData::DateTime2(v) => v.map_or(Val::Null, |v| Val::Text(datetime2_iso(v))),
        ColumnData::DateTimeOffset(v) => v.map_or(Val::Null, |v| Val::Text(datetime_offset_iso(v))),
    }
}

pub(crate) fn to_json(data: &ColumnData<'_>) -> serde_json::Value {
    match to_val(data) {
        Val::Null => serde_json::Value::Null,
        Val::Int(v) => v.into(),
        Val::Float(v) => serde_json::Number::from_f64(v).map_or(serde_json::Value::Null, serde_json::Value::Number),
        Val::Text(v) => v.into(),
        Val::Bool(v) => v.into(),
        Val::Bytes(v) => hex(&v).into(),
    }
}

fn numeric_to_f64(n: tiberius::numeric::Numeric) -> f64 {
    n.value() as f64 / 10f64.powi(n.scale().into())
}

/// The first day that `datetime` and `smalldatetime` count from, and the one for `date`.
const YEAR_1900: Option<NaiveDate> = NaiveDate::from_ymd_opt(1900, 1, 1);
const YEAR_1: Option<NaiveDate> = NaiveDate::from_ymd_opt(1, 1, 1);

/// A day outside the calendar can only come from a broken reply. It becomes a text that nothing reads as a date.
fn ymd(first: Option<NaiveDate>, days: i64) -> String {
    first
        .and_then(|first| first.checked_add_signed(TimeDelta::try_days(days)?))
        .map_or_else(String::new, |day| day.format("%Y-%m-%d").to_string())
}

fn hms(seconds: u64) -> String {
    format!("{:02}:{:02}:{:02}", seconds / 3_600, (seconds / 60) % 60, seconds % 60)
}

fn datetime_iso(v: DateTime) -> String {
    let seconds = u64::from(v.seconds_fragments()) / 300;
    format!("{}T{}", ymd(YEAR_1900, v.days().into()), hms(seconds))
}

fn small_datetime_iso(v: SmallDateTime) -> String {
    let seconds = u64::from(v.seconds_fragments()) * 60;
    format!("{}T{}", ymd(YEAR_1900, v.days().into()), hms(seconds))
}

fn date_iso(v: Date) -> String {
    ymd(YEAR_1, v.days().into())
}

fn time_seconds(v: Time) -> u64 {
    v.increments() / 10u64.pow(v.scale().into())
}

fn time_iso(v: Time) -> String {
    let whole = hms(time_seconds(v));
    let fraction = v.increments() % 10u64.pow(v.scale().into());
    if fraction == 0 { whole } else { format!("{whole}.{fraction:0width$}", width = v.scale().into()) }
}

fn datetime2_iso(v: DateTime2) -> String {
    format!("{}T{}", date_iso(v.date()), time_iso(v.time()))
}

fn datetime_offset_iso(v: DateTimeOffset) -> String {
    // The stored date and time are UTC; the offset only records the original zone.
    format!("{}Z", datetime2_iso(v.datetime2()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_rows_move_native_buffers_without_changing_columns_or_values() {
        use std::borrow::Cow;
        use tiberius::{ColumnType, xml::XmlData};
        let plan = format!("<ShowPlanXML>{}</ShowPlanXML>", " ".repeat(32 * 1024));
        let xml = XmlData::new("<sample>🦀</sample>");
        let binary = vec![3, 5, 8, 13];
        let pointers = (plan.as_ptr(), xml.as_ref().as_ptr(), binary.as_ptr());
        let row = Row::builder()
            .column("Plan", ColumnType::NVarchar, ColumnData::String(Some(Cow::Owned(plan))))
            .column("Detail", ColumnType::Xml, ColumnData::Xml(Some(Cow::Owned(xml))))
            .column("Handle", ColumnType::BigVarBin, ColumnData::Binary(Some(Cow::Owned(binary))))
            .column("Plan", ColumnType::NVarchar, ColumnData::String(Some(Cow::Borrowed("fallback"))))
            .column("Absent", ColumnType::NVarchar, ColumnData::String(None))
            .column("Count", ColumnType::Int4, ColumnData::I32(Some(17)))
            .build();
        let borrowed = from_tds(&row);
        let owned = from_owned_tds(row);
        assert!(owned.columns().eq(borrowed.columns()));
        let mut cells = owned.columns();
        let Some(("plan", Val::Text(plan))) = cells.next() else { panic!("plan") };
        let Some(("detail", Val::Text(xml))) = cells.next() else { panic!("xml") };
        let Some(("handle", Val::Bytes(binary))) = cells.next() else { panic!("binary") };
        assert_eq!((plan.as_ptr(), xml.as_ptr(), binary.as_ptr()), pointers);
    }

    #[test]
    fn converts_dates() {
        assert_eq!(small_datetime_iso(SmallDateTime::new(25_567, 61)), "1970-01-01T01:01:00");
        assert_eq!(datetime_iso(DateTime::new(i32::MAX, 0)), "T00:00:00");
        assert_eq!(datetime_iso(DateTime::new(45_000, 300 * 3_661)), "2023-03-17T01:01:01");
        assert_eq!(date_iso(Date::new(738_000)), "2021-07-30");
        assert_eq!(time_iso(Time::new(36_610_000_000, 7)), "01:01:01");
    }

    #[test]
    fn native_time_and_datetime2_keep_fractional_precision_before_any_display_projection() {
        for (increments, scale, expected) in
            [(36_611_234_567, 7, "01:01:01.1234567"), (3_661_123, 3, "01:01:01.123"), (1, 7, "00:00:00.0000001")]
        {
            let time = Time::new(increments, scale);
            assert_eq!(time_iso(time), expected);
            let native = DateTime2::new(Date::new(738_000), time);
            assert_eq!(to_val(&ColumnData::DateTime2(Some(native))), Val::Text(format!("2021-07-30T{expected}")));
        }
    }

    #[test]
    fn hex_is_prefixed() {
        assert_eq!(hex(&[0xAB, 0x01]), "0xAB01");
    }
}
