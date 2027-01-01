//! What `ANALYZE` found out about the tables and indexes of a file.
use super::{SCHEMA_CONTAINS, STATISTICS, Stat1Row, statistics};
use crate::{
    own_scans::FileAnalysis,
    reads::{FileRead, Recipe, STAT_SOURCE, SharedRow},
    selected::{SelectedRow, counter, gauge},
    session::FileSession,
};
use culprit_model::{NativeIdentity, Result, native_counters::CounterUnit};
use culprit_protocol::{
    RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    saved_scan::ScanUse,
};

impl SharedRow for Stat1Row {
    fn is_valid(&self) -> bool {
        self.is_valid()
    }

    fn publish(self) -> impl IntoIterator<Item = SelectedRow> {
        let id = serde_json::json!([self.table, self.index]).to_string();
        let estimates = self.estimates.into_iter().enumerate();
        let estimates = estimates
            .map(|(at, rows)| gauge(&format!("estimate-{at}"), rows, CounterUnit::Count, STAT_SOURCE, "stat"))
            .collect();
        [counter(STAT_SOURCE, NativeIdentity::new(id), estimates)]
    }
}

pub struct Statistics;

impl FileRead for Statistics {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("sqlite.statistics"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet("not measured yet"),
        on_standby: OnStandby::Answers,
        source: STAT_SOURCE,
        max_rows: 10_000,
        sql: &[SCHEMA_CONTAINS, STATISTICS],
    };
    type Row = Stat1Row;
    const READ_BY: ScanUse<FileAnalysis> = ScanUse::Shared;

    fn rows(file: &mut impl FileSession) -> Result<Option<Vec<Stat1Row>>> {
        statistics(file)
    }

    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = "CREATE TABLE orders(id INTEGER PRIMARY KEY, state TEXT, city TEXT);
        CREATE INDEX by_state ON orders(state, city);
        CREATE TABLE notes(note TEXT);
        INSERT INTO orders VALUES (1, 'open', 'Cluj'), (2, 'open', 'Iasi'), (3, 'lost', 'Iasi');
        INSERT INTO notes VALUES ('value of a customer');
        ANALYZE;";
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        let estimates = [3, 2].map(|rows| serde_json::json!({ "value": { "value": rows.to_string() } }));
        serde_json::json!({ "identity": { "id": r#"["orders","by_state"]"# }, "counters": estimates })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Answers;

    #[test]
    fn a_file_that_nobody_analyzed_has_no_statistics_and_an_empty_table_of_them_has_no_rows() {
        let there = || vec![vec![Some("1".into())]];
        assert_eq!(Statistics::rows(&mut Answers(vec![vec![]])).unwrap(), None);
        assert_eq!(Statistics::rows(&mut Answers(vec![there(), vec![]])).unwrap(), Some(vec![]));
        // A table without an index has a number of rows and nothing else.
        let row = vec![Some("orders".into()), None, Some("12".into())];
        let rows = Statistics::rows(&mut Answers(vec![there(), vec![row]])).unwrap().unwrap();
        assert_eq!((rows.len(), rows[0].index.as_deref(), rows[0].estimates.len()), (1, None, 1));
    }
}
