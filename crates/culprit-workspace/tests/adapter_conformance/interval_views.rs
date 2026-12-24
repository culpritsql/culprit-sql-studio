//! What the views of a warehouse say about the shared cases. The archive's reader proves the same verdicts in
//! `evidence::tests::interval_reads`.
use crate::capture_fixtures::{
    derived_diagnoses::labeled_diagnosis,
    interval_reads::{IntervalCase, Verdict, cases, unidentified},
};
use serde_json::Value;
use std::collections::BTreeMap;

pub const LABEL: &str = "Interval reads";
pub const UNIDENTIFIED_LABEL: &str = "Interval reads of an unidentified database";
/// The columns of the list of intervals, in the order that `assert_verdicts` reads them.
pub const LISTED: [&str; 5] = ["IntervalId", "State", "RuntimeIncluded", "WaitsIncluded", "PublishedRevisions"];
/// The counts of the guide's example, after the total.
pub const COUNTS: [&str; 5] = ["IntervalsCounted", "RowsMissing", "Ambiguous", "NotPublished", "DatabaseNotIdentified"];

/// `executions` and `waits` hold one row for each interval of which the views return rows: its ID and its total.
pub fn assert_verdicts(cases: &[IntervalCase], listed: &[Vec<Value>], executions: &[Vec<Value>], waits: &[Vec<Value>]) {
    let totals = |rows: &[Vec<Value>]| {
        let total = |row: &Vec<Value>| (text(&row[0]).to_owned(), text(&row[1]).parse::<u64>().unwrap());
        rows.iter().map(total).collect::<BTreeMap<_, _>>()
    };
    let (executions, waits) = (totals(executions), totals(waits));
    assert_eq!(listed.len(), cases.len(), "each interval is listed once");
    for case in cases {
        let (id, name) = (format!("native-hour-{}", case.hour), case.name);
        let row = listed.iter().find(|row| row[0] == id).unwrap_or_else(|| panic!("{name}: the interval is missing"));
        let counted = executions.get(&id).copied();
        let verdict = match text(&row[1]) {
            "complete" => Verdict::Counts(counted.unwrap()),
            "rows-missing" => Verdict::RowsMissing,
            "ambiguous" => Verdict::Ambiguous,
            "not-published" => Verdict::NotPublished,
            "database-not-identified" => Verdict::DatabaseNotIdentified,
            other => panic!("{name}: {other}"),
        };
        assert_eq!(verdict, case.verdict, "{name}");
        assert_eq!(counted.is_some(), matches!(case.verdict, Verdict::Counts(_)), "{name}");
        assert_eq!(row[2], counted.is_some(), "{name}: the list and the rows agree");
        assert_eq!(row[3], waits.contains_key(&id), "{name}: the list and the wait rows agree");
        // The read without all of its runtime rows still has all of its waits.
        let waits_count = matches!(case.verdict, Verdict::Counts(_) | Verdict::RowsMissing);
        assert_eq!(row[3], waits_count, "{name}");
        assert_eq!(row[4], case.reads.iter().filter(|read| read.published).count(), "{name}");
    }
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

#[test]
fn a_label_belongs_to_the_database_of_the_cases() {
    for read in [&cases()[0].reads[0], &unidentified().reads[0]] {
        let (source, output) = labeled_diagnosis(read.source.target.clone(), LABEL);
        assert_eq!(source.target, read.source.target);
        assert_eq!(output.description.display.connection_alias, LABEL);
    }
}
