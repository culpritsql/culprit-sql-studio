//! What was wrong with an answer that a reader couldn't use. Names and kinds only, never the value.
use crate::i18n::Message;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// What a reader needs in a column.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum ExpectedValue {
    WholeNumber,
    Number,
    Flag,
    Text,
    Id,
    Time,
    LogPosition,
    /// NULL, because the rest of the row says that there is nothing to report.
    Nothing,
}

/// What the server sent there instead.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum FoundValue {
    /// The answer has no column of this name.
    NoColumn,
    Null,
    OtherType,
    /// A number of the right type, but too small or too big.
    OutOfRange,
    /// The right type, but a value that can't stand there, such as a time that isn't one.
    OtherValue,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum RefusedAnswer {
    Column {
        /// The name that the statement gives it.
        column: String,
        expected: ExpectedValue,
        found: FoundValue,
    },
    Rows {
        expected: u32,
        /// How many came. The server may have had more, because each read has a row limit.
        found: u32,
    },
}

impl RefusedAnswer {
    pub fn column(column: impl Into<String>, expected: ExpectedValue, found: FoundValue) -> Self {
        Self::Column { column: column.into(), expected, found }
    }

    pub fn message(&self) -> Message {
        match self {
            Self::Column { column, expected, found } => {
                let expected = match expected {
                    ExpectedValue::WholeNumber => "whole_number",
                    ExpectedValue::Number => "number",
                    ExpectedValue::Flag => "flag",
                    ExpectedValue::Text => "text",
                    ExpectedValue::Id => "id",
                    ExpectedValue::Time => "time",
                    ExpectedValue::LogPosition => "log_position",
                    ExpectedValue::Nothing => "nothing",
                };
                let found = match found {
                    FoundValue::NoColumn => "no_column",
                    FoundValue::Null => "null",
                    FoundValue::OtherType => "other_type",
                    FoundValue::OutOfRange => "out_of_range",
                    FoundValue::OtherValue => "other_value",
                };
                crate::message!("collection.refused_column", column = column, expected = expected, found = found)
            }
            Self::Rows { expected, found } => {
                crate::message!("collection.refused_rows", expected = *expected, found = *found)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_answer_names_its_column_and_says_what_was_wrong_with_it() {
        let message = |expected, found| RefusedAnswer::column("log_size", expected, found).message().render();
        use {ExpectedValue as E, FoundValue as F};
        for (expected, found, words) in [
            (E::WholeNumber, F::OutOfRange, "should have a whole number, but the number was out of range."),
            (E::Number, F::Null, "should have a number, but it was NULL."),
            (E::Flag, F::OtherType, "should have yes or no, but it had another type."),
            (E::Text, F::NoColumn, "should have text, but the answer has no such column."),
            (E::Id, F::OtherValue, "should have an ID, but it had a value that can't stand there."),
            (E::Time, F::OtherValue, "should have a time, but it had a value that can't stand there."),
            (E::LogPosition, F::Null, "should have a log position, but it was NULL."),
            (E::Nothing, F::OtherValue, "should have no value, but it had a value that can't stand there."),
        ] {
            assert_eq!(
                message(expected, found),
                format!("The server's answer couldn't be used. Its column log_size {words}")
            );
        }
        for (found, words) in [(0, "none came"), (2, "2 came")] {
            assert_eq!(
                RefusedAnswer::Rows { expected: 1, found }.message().render(),
                format!("The server's answer couldn't be used. It should have 1 row, but {words}.")
            );
        }
    }

    #[test]
    fn a_refused_answer_is_saved_by_its_names() {
        let column = RefusedAnswer::column("log_size", ExpectedValue::WholeNumber, FoundValue::OutOfRange);
        for (answer, saved) in [
            (column, r#"{"kind":"column","column":"log_size","expected":"whole-number","found":"out-of-range"}"#),
            (RefusedAnswer::Rows { expected: 1, found: 2 }, r#"{"kind":"rows","expected":1,"found":2}"#),
        ] {
            assert_eq!(serde_json::to_string(&answer).unwrap(), saved);
            assert_eq!(serde_json::from_str::<RefusedAnswer>(saved).unwrap(), answer);
        }
    }
}
