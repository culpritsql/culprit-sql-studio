//! Every candidate is evaluated against the same statement set, measured horizon and catalog rows.
use std::collections::HashMap;

use culprit_model::{
    Profile,
    reports::advice::{CandidateSource, IndexCandidate},
};

use super::tables::TableActivity;
use crate::refine::{RefinableFinding, without_database};
use crate::table_catalog::{TableCatalogIndex, TableMatch, folded_key};
use crate::workload_evidence::RecordedStatements;

pub(super) struct ObservedTables<'a> {
    rows: Vec<TableActivity<'a>>,
    positions: TableCatalogIndex,
}

impl<'a> ObservedTables<'a> {
    pub(super) fn new(rows: Vec<TableActivity<'a>>) -> Self {
        let positions = TableCatalogIndex::new(rows.iter().map(|row| folded_key(row.table.schema(), row.table.name())));
        Self { rows, positions }
    }

    fn lookup(&self, schema: &str, table: &str) -> Option<TableMatch> {
        let (schema, table) = folded_key(schema, table);
        self.positions.lookup(Some(schema), table)
    }

    pub(super) fn unique(&self, schema: &str, table: &str) -> Option<&TableActivity<'a>> {
        let TableMatch::Unique(position) = self.lookup(schema, table)? else { return None };
        self.rows.get(position)
    }

    pub(super) fn ambiguous(&self, schema: &str, table: &str) -> bool {
        self.lookup(schema, table) == Some(TableMatch::Ambiguous)
    }

    pub(super) fn roots(&self) -> impl Iterator<Item = &TableActivity<'a>> {
        self.rows.iter().filter(|row| !row.partition && !self.ambiguous(row.table.schema(), row.table.name()))
    }
}

pub(super) fn all_historical<P, C, V, W>(
    candidate: &IndexCandidate,
    statements: &RecordedStatements<'_, P, C, V, W>,
) -> bool {
    !candidate.queries.is_empty()
        && candidate.queries.iter().all(|q| statements.query(&q.id).is_some_and(|query| statements.is_history(query)))
}

/// A foreign key can warrant an index without current reads. Other recommendations
/// need current material work and every statement they rely on must be measurable.
fn retain_current_work<P, C, V, W>(
    candidate: &mut IndexCandidate,
    statements: &RecordedStatements<'_, P, C, V, W>,
) -> bool {
    let foreign_key = candidate.source == CandidateSource::ForeignKey;
    let mut historical = Vec::new();
    candidate.queries.retain(|q| {
        if let Some(query) = statements.query(&q.id).filter(|query| statements.is_history(query)) {
            historical.push(query);
            return false;
        }
        true
    });
    if !foreign_key && !statements.has_index_work(candidate.queries.iter().map(|q| q.id.as_str())) {
        return false;
    }
    if !historical.is_empty()
        && let (Some(share), Some(workload)) = (candidate.db_time_share, statements.workload)
        && let Some(gone) = culprit_check_kit::workload_finding::query_impact(workload, &historical)
    {
        candidate.db_time_share = Some(share - gone.share).filter(|s| *s > 0.0);
    }
    true
}

pub(super) fn prune_and_rank<P, C, V, W>(
    profile: &Profile,
    database: &str,
    tables: &ObservedTables<'_>,
    findings: &[impl RefinableFinding],
    statements: &RecordedStatements<'_, P, C, V, W>,
    candidates: &mut Vec<IndexCandidate>,
) -> usize {
    let by_id: HashMap<_, _> = findings.iter().map(|f| (f.finding().id.as_str(), f.finding())).collect();
    let before = candidates.len();
    candidates.retain_mut(|candidate| {
        if let Some(finding) = candidate.finding_id.as_deref().and_then(|id| by_id.get(id))
            && (finding.inactive || (candidate.source != CandidateSource::ForeignKey && !finding.is_actionable()))
        {
            return false;
        }
        if !tables.positions.is_empty() && tables.unique(&candidate.schema, &candidate.table).is_none() {
            return false;
        }
        if !retain_current_work(candidate, statements) {
            return false;
        }
        if profile.advisor_strips_database_prefix() {
            candidate.reason = without_database(&candidate.reason, database, profile.grammar());
        }
        true
    });
    candidates.sort_by(|a, b| {
        b.db_time_share
            .unwrap_or(0.0)
            .total_cmp(&a.db_time_share.unwrap_or(0.0))
            .then(b.lookups.unwrap_or(0.0).total_cmp(&a.lookups.unwrap_or(0.0)))
            .then(b.table_rows.unwrap_or(0.0).total_cmp(&a.table_rows.unwrap_or(0.0)))
    });
    before - candidates.len()
}
