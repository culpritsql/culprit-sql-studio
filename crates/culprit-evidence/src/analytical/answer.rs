//! What an answer of the warehouse means once it could be read. Every store decides it here, so the same answer has the
//! same effect.
use culprit_model::error::{DatabaseFailure, FailureClass, HttpFailure};
use culprit_model::{Error, ErrorDetail, Result, error_detail::DeliveryProblem, locate_error, message};
use std::collections::BTreeSet;

/// Enough to find the table.
const MAX_NAMED_COLUMNS: usize = 10;

/// What the warehouse doesn't have as it is expected, each as `Name (type)`: a column that isn't there, or that has
/// another type.
pub fn lacking<'a>(
    expected: impl IntoIterator<Item = (&'a str, &'a str)>,
    shown: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Vec<String> {
    let shown = shown.into_iter().collect::<BTreeSet<_>>();
    let expected = expected.into_iter().filter(|column| !shown.contains(column));
    expected.map(|(name, kind)| format!("{name} ({kind})")).collect()
}

/// Columns are pairs of a name and a type. More rows than asked for say nothing about the rows themselves, so the
/// question is repeated.
pub fn check_answer<'a>(
    expected: impl Iterator<Item = (&'a str, &'a str)>,
    answered: impl Iterator<Item = (&'a str, &'a str)>,
    rows: usize,
    row_limit: usize,
) -> Result<()> {
    let (expected, answered) = (expected.collect::<Vec<_>>(), answered.collect::<Vec<_>>());
    if expected != answered {
        let mut lacking = lacking(expected, answered);
        lacking.truncate(MAX_NAMED_COLUMNS);
        return Err(other_columns(lacking));
    }
    if rows > row_limit {
        return Err(locate_error!(DeliveryProblem::Capacity.error(), "delivery.warehouse.answer_rows"));
    }
    Ok(())
}
fn other_columns(lacking: Vec<String>) -> Error {
    let mut error = DeliveryProblem::OtherColumns.error();
    if !lacking.is_empty() {
        error = error.with_message(message!("evidence.warehouse.other_columns", columns = lacking.join(", ")));
    }
    locate_error!(error, "delivery.warehouse.answer_columns")
}
pub fn has_other_columns(error: &Error) -> bool {
    error.detail == Some(ErrorDetail::Delivery(DeliveryProblem::OtherColumns))
}
/// The warehouse refused the request itself, neither whoever sent it nor its number. A column that somebody dropped or
/// changed is one reason, and the refusal doesn't say which it was. Only the question about the columns does.
pub fn may_lack_columns(error: &Error) -> bool {
    use DatabaseFailure::{MissingObject, Other};
    let class = error.diagnostic().and_then(|diagnostic| diagnostic.class.as_ref());
    matches!(
        class,
        Some(FailureClass::Http(HttpFailure::Other) | FailureClass::Database { kind: MissingObject | Other, .. })
    )
}

#[cfg(test)]
mod tests {
    use super::{check_answer, has_other_columns};
    use culprit_model::error_detail::DeliveryProblem;

    const EXPECTED: [(&str, &str); 2] = [("Id", "string"), ("Count", "long")];

    #[test]
    fn other_columns_are_a_changed_table_and_too_many_rows_are_not() {
        let answer = |columns: &[(&'static str, &'static str)], rows| {
            check_answer(EXPECTED.into_iter(), columns.iter().copied(), rows, 2)
        };
        answer(&EXPECTED, 2).unwrap();
        let error = answer(&EXPECTED, 3).unwrap_err();
        assert_eq!(error.detail, DeliveryProblem::Capacity.error().detail);
        assert!(!has_other_columns(&error));
        for (columns, named) in [
            (&[("Id", "string"), ("Count", "real")][..], "Count (long)"),
            (&[("Count", "long")], "Id (string)"),
            (&[], "Id (string), Count (long)"),
            (&[("Count", "long"), ("Id", "string")], ""),
            (&[("Id", "string"), ("Count", "long"), ("Private", "string")], ""),
        ] {
            let error = answer(columns, 3).unwrap_err();
            assert!(has_other_columns(&error) && error.message.contains(named), "{}", error.message);
            assert!(!error.message.contains("Private"), "only our own names: {}", error.message);
        }
    }

    #[test]
    fn a_message_names_the_first_ten_columns_that_are_missing() {
        let names: Vec<_> = (1..=11).map(|column| format!("Column{column}")).collect();
        let expected = names.iter().map(|name| (name.as_str(), "long"));
        let error = check_answer(expected, std::iter::empty(), 0, 2).unwrap_err();
        assert!(error.message.contains("Column10 (long)"), "{}", error.message);
        assert!(!error.message.contains("Column11"), "{}", error.message);
    }
}
