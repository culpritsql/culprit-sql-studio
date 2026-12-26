use super::*;
use culprit_model::{LocalizedText, Metric, SourceOutcome, SourceState, format, message, t};

/// One qualified catalog selection. Rowgroup numbers carry no identity across captures.
pub struct ColumnstoreRowgroupRead<'a> {
    context: NativeReadContext,
    target: &'a MssqlColumnstoreTarget,
    index_type: u8,
    coverage: &'a StateSourceCoverage,
}

impl<'a> ColumnstoreRowgroupRead<'a> {
    pub(crate) fn from_original(
        context: NativeReadContext,
        target: &'a MssqlColumnstoreTarget,
        index_type: u8,
        coverage: &'a StateSourceCoverage,
    ) -> Result<Self> {
        if !rowgroup_owner_is_qualified(&context)
            || !target.is_valid()
            || !is_columnstore_index_type(index_type)
            || !valid_coverage(coverage, coverage.records)
        {
            return invalid();
        }
        Ok(Self { context, target, index_type, coverage })
    }

    pub fn into_context(self) -> NativeReadContext {
        self.context
    }

    pub fn contains(&self, point: &MssqlColumnstoreRowgroup) -> bool {
        self.coverage.admits_row() && point.fits_original(&self.context, self.target, self.index_type)
    }

    pub fn explain<'row>(
        self,
        observations: impl IntoIterator<Item = Result<(&'row str, &'row MssqlColumnstoreRowgroup)>>,
        read_complete: bool,
    ) -> Result<ColumnstoreRowgroupReport> {
        let mut keys = BTreeSet::new();
        let mut points = Vec::new();
        for observation in observations {
            let (key, point) = observation?;
            if points.len() >= self.coverage.records as usize
                || !self.contains(point)
                || point.key()? != key
                || !keys.insert(key)
            {
                return invalid();
            }
            points.push((key, point));
        }
        let Self { context, target, coverage, .. } = self;
        if read_complete && points.len() != coverage.records as usize {
            return invalid();
        }
        let missing = !read_complete || points.len() != coverage.records as usize;
        let state = if missing {
            if points.is_empty() { SourceState::Unavailable } else { SourceState::Partial }
        } else {
            coverage.state
        };
        let reason = if missing {
            Some(message!("view.columnstore_rowgroups.partial"))
        } else {
            coverage.failure_message(|_| message!("view.columnstore_rowgroups.unavailable"))
        };
        let mut limitations = vec![
            t!("view.columnstore_rowgroups.limit.point"),
            t!("view.columnstore_rowgroups.limit.bytes"),
            t!("view.columnstore_rowgroups.limit.deleted"),
        ];
        if state == SourceState::Partial || state == SourceState::Unavailable {
            limitations.push(t!("view.columnstore_rowgroups.partial"));
        }
        points.sort_by_key(|(_, point)| (point.partition_number, point.row_group_id));
        let entries = points
            .iter()
            .map(|(key, point)| ColumnstoreRowgroupEntry {
                observation_key: key.to_string(),
                observed_at: point.observed_at.clone(),
                partition_number: point.partition_number,
                row_group_id: point.row_group_id,
                state: point.state,
                title: t!(
                    "view.columnstore_rowgroups.entry",
                    partition = format::digits(point.partition_number.to_string()),
                    group = format::digits(point.row_group_id.to_string())
                ),
                metrics: vec![
                    Metric::said_text(
                        culprit_model::key!("view.columnstore_rowgroups.state"),
                        t!(
                            "view.columnstore_rowgroups.state_value",
                            state = match point.state {
                                0 => "invisible",
                                1 => "open",
                                2 => "closed",
                                3 => "compressed",
                                4 => "tombstone",
                                _ => "unknown",
                            }
                        ),
                    ),
                    quantity(culprit_model::key!("view.columnstore_rowgroups.rows"), point.total_rows),
                    quantity(culprit_model::key!("view.columnstore_rowgroups.deleted"), point.deleted_rows),
                    quantity(culprit_model::key!("view.columnstore_rowgroups.bytes"), point.size_bytes),
                ],
            })
            .collect();
        Ok(ColumnstoreRowgroupReport {
            context,
            target: target.clone(),
            source: SourceOutcome { source: coverage.source_id()?, state, reason: reason.map(LocalizedText::new) },
            read_complete,
            native_rows: coverage.records,
            observed_rows: points.len() as u32,
            title: message!("view.columnstore_rowgroups.title").into(),
            summary: if matches!(state, SourceState::Collected | SourceState::Empty) {
                t!("view.columnstore_rowgroups.summary", count = format::digits(points.len().to_string()))
            } else {
                t!("view.columnstore_rowgroups.unavailable")
            },
            limitations,
            investigation: t!("view.columnstore_rowgroups.investigate"),
            verify: t!("view.columnstore_rowgroups.verify"),
            entries,
        })
    }
}

fn quantity(key: &str, value: Option<culprit_model::Counter>) -> Metric {
    Metric::said_text(
        key,
        value.map(|value| format::digits(value.into())).unwrap_or_else(|| t!("view.columnstore_rowgroups.unknown")),
    )
}
pub use culprit_mssql_portable::reports::columnstore::ColumnstoreRowgroupEntry;
pub type ColumnstoreRowgroupReport =
    culprit_mssql_portable::reports::columnstore::ColumnstoreRowgroupReport<culprit_protocol::NativeReadContext>;

#[cfg(test)]
mod tests;
