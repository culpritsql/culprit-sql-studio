//! Translate wire values at the driver boundary. The session owns native row validation.
use culprit_model::Result;
pub(crate) use culprit_mysql_knowledge::reads::session::{
    Rec, Value, decoded_value_bytes, explain_one, query, query_one, query_with, value_text,
};
use mysql_async::{Row, Value as WireValue};

use crate::connect::TAG;

pub(crate) fn decode_row(row: Row) -> Result<Rec> {
    let columns = row.columns_ref().iter().map(|column| column.name_str().into_owned()).collect();
    Rec::from_native(columns, decode_values(row.unwrap()))
}

pub(crate) fn decode_values(values: Vec<WireValue>) -> Vec<Value> {
    values
        .into_iter()
        .map(|value| match value {
            WireValue::NULL => Value::Null,
            WireValue::Bytes(bytes) => Value::Bytes(bytes),
            WireValue::Int(number) => Value::Int(number),
            WireValue::UInt(number) => Value::UInt(number),
            WireValue::Float(number) => Value::Float(number),
            WireValue::Double(number) => Value::Double(number),
            WireValue::Date(year, month, day, hour, minute, second, micros) => {
                Value::Date(year, month, day, hour, minute, second, micros)
            }
            WireValue::Time(negative, days, hours, minute, second, micros) => {
                Value::Time(negative, days, hours, minute, second, micros)
            }
        })
        .collect()
}

pub(crate) fn wire_parameters(parameters: &[Value]) -> Vec<WireValue> {
    parameters
        .iter()
        .map(|value| match value {
            Value::Null => WireValue::NULL,
            Value::Bytes(bytes) => WireValue::Bytes(bytes.clone()),
            Value::Int(number) => WireValue::Int(*number),
            Value::UInt(number) => WireValue::UInt(*number),
            Value::Float(number) => WireValue::Float(*number),
            Value::Double(number) => WireValue::Double(*number),
            Value::Date(year, month, day, hour, minute, second, micros) => {
                WireValue::Date(*year, *month, *day, *hour, *minute, *second, *micros)
            }
            Value::Time(negative, days, hours, minute, second, micros) => {
                WireValue::Time(*negative, *days, *hours, *minute, *second, *micros)
            }
        })
        .collect()
}

pub fn tagged(sql: &str) -> String {
    if sql.starts_with(TAG) { sql.to_owned() } else { format!("{TAG} {sql}") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_parameters_and_result_cells_keep_precision_and_nullability() {
        let values = [
            Value::Null,
            Value::Bytes(vec![0, 255]),
            Value::UInt(u64::MAX),
            Value::Int(i64::MIN),
            Value::Float(1.5),
            Value::Double(1.5),
            Value::Date(2026, 1, 2, 3, 4, 5, 6),
            Value::Time(true, 3, 5, 6, 7, 8),
        ];
        assert_eq!(decode_values(wire_parameters(&values)), values);
    }
}
