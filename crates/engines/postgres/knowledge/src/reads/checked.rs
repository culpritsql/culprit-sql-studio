//! The reads whose rows a check looks at as they are. A live scan asks each of them as the collector's capture does, so a
//! new one needs no line in the scan.
use super::{CHECKED, OwnPageRow, PageRead, Read, workload::stops_scan};
use crate::paged_capture::{PageHeader, PageRow};
use culprit_model::{Coverage, Error, ErrorCode, Result, StateSourceCoverage, locate_error};
use culprit_protocol::{
    CollectionBudget, CollectionStop, SnapshotRecord,
    declared_reads::{CheckedRows, RowsOfReads},
    saved_scan::ObservedFact,
};
use std::time::Duration;

/// All of them together. Each one gets what is left of it, if its own limit isn't smaller.
pub const TOGETHER: Duration = Duration::from_secs(10);

/// Approved or not: the approval is for a collector, which sends a read again and again without being asked.
pub fn checked_reads() -> impl Iterator<Item = (PageRead, CheckedRows)> {
    Read::ALL.iter().zip(CHECKED).filter_map(|(read, rows)| match read {
        Read::Page(page) => rows.map(|rows| (*page, rows)),
        // The table refuses a check of their rows, because no scan can ask them by itself.
        _ => None,
    })
}

/// A row that the scan hands on as the read decoded it.
pub struct CheckedPageRow {
    rows: CheckedRows,
    row: OwnPageRow,
}

impl CheckedPageRow {
    /// Its place in the scan.
    pub fn observed<Fact: RowsOfReads + From<OwnPageRow>>(self) -> Result<ObservedFact<Fact>> {
        self.rows.observed(self.row.into()).ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))
    }
}

/// The same for a page, whose row can also be one that every engine has.
pub fn own_record(header: &PageHeader, row: PageRow) -> Result<SnapshotRecord<OwnPageRow>> {
    header.qualify(row)?.bind(|_, row| match row {
        PageRow::Own(row) => Ok(row),
        _ => Err(locate_error!(CollectionStop::InvalidPage.error())),
    })
}

/// What the checked reads of one scan found, and how each of them ended.
#[derive(Default)]
pub struct CheckedAnswers {
    rows: Vec<CheckedPageRow>,
    coverage: Coverage,
    /// Set once the server is gone, or may still be busy with a statement of ours. The others then fail with it, and nobody
    /// asks them.
    lost: Option<Error>,
}

impl CheckedAnswers {
    /// What the next read may spend, if so much is left of the time for all of them.
    pub fn budget(&self, read: PageRead, left: Duration) -> Result<CollectionBudget> {
        if let Some(lost) = &self.lost {
            return Err(lost.clone());
        }
        let left = u32::try_from(left.as_millis()).unwrap_or(u32::MAX);
        if left == 0 {
            return Err(CollectionStop::TimedOut.error());
        }
        let own = Read::Page(read).bounded(&CollectionBudget::default());
        Ok(CollectionBudget {
            total_timeout_ms: own.total_timeout_ms.min(left),
            statement_timeout_ms: own.statement_timeout_ms.min(left),
            ..own
        })
    }

    /// A read that failed has no rows, and the coverage says why. So it never looks like an empty list.
    pub fn add(&mut self, rows: CheckedRows, answer: Result<(Vec<OwnPageRow>, Vec<StateSourceCoverage>)>) {
        let source = rows.source();
        let kept = answer.and_then(|(found, ended)| {
            let ended = ended.iter().find(|ended| ended.source == source.name);
            let ended = ended.ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
            self.coverage.captured(source, ended, found.len())?;
            self.rows.extend(found.into_iter().map(|row| CheckedPageRow { rows, row }));
            Ok(())
        });
        if let Err(error) = kept {
            self.coverage.source_failed(source, &error);
            if matches!(error.code, ErrorCode::ConnectionFailed | ErrorCode::AuthFailed) || stops_scan(&error) {
                self.lost = Some(error);
            }
        }
    }

    pub(super) fn record(self, coverage: &mut Coverage) -> Vec<CheckedPageRow> {
        coverage.merge(self.coverage);
        self.rows
    }
}

/// A read for the tests, as if a check looked at its rows. The table can be without one.
#[cfg(any(test, feature = "native-test-support"))]
pub mod example {
    use super::*;
    use crate::retention::RetentionCoverage;
    use culprit_model::Source;
    use culprit_protocol::declared_reads::CheckedRow;

    pub const SOURCE: Source =
        Source { name: RetentionCoverage::SOURCE, reads: Source::BY_NAME, delivers: &[], needs: &[] };
    pub const ROWS: CheckedRows = CheckedRows::of::<RetentionCoverage>();
    pub const READ: PageRead = PageRead::Cleanup;

    impl CheckedRow for RetentionCoverage {
        const SOURCE: &'static Source = &SOURCE;
        fn subject_key(&self) -> String {
            self.native_sources.concat()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        example::{ROWS, SOURCE},
        *,
    };
    use crate::{retention::RetentionCoverage, transaction_metadata::test_support::request::Fact};
    use culprit_model::coverage::SourceState;

    fn row() -> OwnPageRow {
        let row = RetentionCoverage { native_sources: vec!["pg_stat_activity".into()], qualified_horizons: Vec::new() };
        OwnPageRow::RetentionCoverage(Box::new(row))
    }

    fn outcomes(answers: CheckedAnswers) -> (Vec<CheckedPageRow>, Option<SourceState>) {
        let mut coverage = Coverage::default();
        let rows = answers.record(&mut coverage);
        (rows, coverage.outcomes().first().map(|outcome| outcome.state))
    }

    #[test]
    fn a_checked_row_comes_into_the_scan_as_its_read_brought_it() {
        let mut answers = CheckedAnswers::default();
        let ended = StateSourceCoverage::collected(SOURCE.name.into(), 1);
        answers.add(ROWS, Ok((vec![row()], vec![ended])));
        let (rows, state) = outcomes(answers);
        assert_eq!(state, Some(SourceState::Collected));
        let seen: Vec<ObservedFact<Fact>> = rows.into_iter().map(|row| row.observed().unwrap()).collect();
        assert_eq!(seen[0].source, SOURCE.name);
        assert!(matches!(&seen[0].fact, Fact::RetentionCoverage(row) if row.native_sources.len() == 1));
    }

    #[test]
    fn a_checked_read_that_says_nothing_about_its_source_has_failed() {
        let mut answers = CheckedAnswers::default();
        answers.add(ROWS, Ok((vec![row()], vec![StateSourceCoverage::collected("another".into(), 1)])));
        let (rows, state) = outcomes(answers);
        assert!(rows.is_empty());
        assert_eq!(state, Some(SourceState::Unavailable));
    }

    #[test]
    fn the_checked_reads_share_their_time_and_end_with_the_server() {
        let left = Duration::from_millis(700);
        let mut answers = CheckedAnswers::default();
        let budget = answers.budget(PageRead::Tables, left).unwrap();
        assert_eq!((budget.total_timeout_ms, budget.statement_timeout_ms), (700, 700));
        let own = Read::Page(PageRead::Tables).bounded(&CollectionBudget::default());
        assert!(own.total_timeout_ms > 700);
        assert_eq!(answers.budget(PageRead::Tables, Duration::from_secs(60)).unwrap(), own);
        let stop = |error: Error| CollectionStop::from_error(&error);
        assert_eq!(answers.budget(PageRead::Tables, Duration::ZERO).map_err(stop), Err(CollectionStop::TimedOut));

        // The next read can still have an answer after one that ran out of time.
        answers.add(ROWS, Err(CollectionStop::TimedOut.error()));
        assert!(answers.budget(PageRead::Tables, left).is_ok());
        answers.add(ROWS, Err(Error::new(ErrorCode::ConnectionFailed, "gone")));
        assert_eq!(answers.budget(PageRead::Tables, left).unwrap_err().code, ErrorCode::ConnectionFailed);
        assert_eq!(outcomes(answers).1, Some(SourceState::Unavailable));
    }
}
