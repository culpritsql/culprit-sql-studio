//! Table advice uses the same counters and thresholds as the corresponding diagnoses.
//! Only a matching finding can authorize a row in the advisor.

use std::collections::HashMap;

use culprit_check_kit::{
    counter_period::CounterWindow, index_findings::table_writes_per_day, settings::per_day_is_measured,
};
use culprit_model::{
    finding::{FindingRole, SubjectKind},
    format, key,
    reports::advice::{AdviceQuery, TableAdvice, TableAdviceKind},
    t,
};

use crate::{
    indexes::{catalog::CatalogReview, scan_heavy::full_scans_measured},
    refine::{RefinableFinding, RefineTable},
    workload_evidence::RecordedStatements,
};

use crate::table_catalog::{TableCatalogIndex, TableMatch, folded_key};

pub struct ObservedTables<'a> {
    rows: Vec<TableActivity<'a>>,
    positions: TableCatalogIndex,
}

impl<'a> FromIterator<TableActivity<'a>> for ObservedTables<'a> {
    fn from_iter<T: IntoIterator<Item = TableActivity<'a>>>(rows: T) -> Self {
        let rows: Vec<_> = rows.into_iter().collect();
        let positions = TableCatalogIndex::new(rows.iter().map(|row| folded_key(row.table.schema(), row.table.name())));
        Self { rows, positions }
    }
}

impl<'a> ObservedTables<'a> {
    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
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

pub struct TableActivity<'a> {
    pub table: &'a dyn RefineTable,
    pub partition: bool,
    pub kind: Option<&'a str>,
    pub seq_scans: Option<f64>,
    pub seq_rows_read: Option<f64>,
    pub is_heap: Option<bool>,
    pub forwarded_fetches: Option<f64>,
    pub deletes: Option<f64>,
    pub row_writes: Option<f64>,
}

impl TableActivity<'_> {
    fn advice(
        &self,
        kind: TableAdviceKind,
        finding_id: &str,
        reason: String,
        indexes: usize,
        writes_per_day: Option<f64>,
    ) -> TableAdvice {
        TableAdvice {
            kind,
            schema: self.table.schema().to_owned(),
            table: self.table.name().to_owned(),
            rows: self.table.rows(),
            reason,
            indexes: Some(indexes as f64),
            writes_per_day,
            full_scans_per_day: None,
            rows_scanned_per_day: None,
            forwarded_per_day: None,
            sql: None,
            queries: Vec::new(),
            finding_id: Some(finding_id.to_owned()),
        }
    }
}

fn scan_reason(reading: CounterWindow, scans: f64, rows: f64, days: f64, queries: &[AdviceQuery]) -> String {
    [
        t!(
            "view.advisor.table.scan_heavy",
            how_many = reading.period.how_many(scans, days, key!("common.noun.time"), reading.say_per_day),
            rows = format::count(rows)
        ),
        match queries.len() {
            0 => t!("view.advisor.table.scan_heavy_unexplained"),
            1 => t!("view.advisor.table.scan_heavy_explain_one"),
            _ => t!("view.advisor.table.scan_heavy_explain_many"),
        },
    ]
    .join(" ")
}

/// Keep catalog order, the first ranked finding of each role and its original linked queries.
pub(super) fn table_advice<'a, F: RefinableFinding, P, C, V, W>(
    catalog: &CatalogReview<'_>,
    tables: impl IntoIterator<Item = &'a TableActivity<'a>>,
    findings: &[F],
    statements: &RecordedStatements<'_, P, C, V, W>,
    reading: CounterWindow,
    since: &str,
) -> Vec<TableAdvice> {
    let mut by_table = HashMap::<_, Vec<_>>::new();
    for item in findings {
        let finding = item.finding();
        if finding.subject.kind == SubjectKind::Table
            && let Some(role @ (FindingRole::ScanHeavy | FindingRole::HeapTable | FindingRole::OverIndexed)) =
                item.facts().refine_role
            && let Some((schema, table)) = crate::table_catalog::table_reference(&item.facts().catalog_refs)
            && finding.subject.name == format!("{schema}.{table}")
        {
            by_table.entry((schema, table)).or_default().push((role, finding));
        }
    }
    let mut advice = Vec::new();
    for activity in tables {
        let table = activity.table;
        let Some(evidence) = by_table.get(&(table.schema(), table.name())) else { continue };
        let find = |wanted| evidence.iter().find_map(|&(role, f)| (role == wanted).then_some(f));
        let indexes = catalog.indexes_on(table.schema(), table.name(), activity.row_writes);
        let daily_writes =
            indexes.total_writes.zip(reading.days).and_then(|(total, days)| table_writes_per_day(total, days));

        if let Some(f) = find(FindingRole::ScanHeavy)
            && let Some((scans, rows, days)) =
                full_scans_measured(table.rows(), activity.seq_scans, activity.seq_rows_read, reading.days)
        {
            let queries: Vec<_> = f
                .queries
                .iter()
                .filter_map(|r| statements.query(&r.id))
                .map(|q| super::advice_query(statements.workload, q))
                .collect();
            let reason = scan_reason(reading, scans, rows, days, &queries);
            let mut row =
                activity.advice(TableAdviceKind::ScanHeavy, f.id.as_str(), reason, indexes.count, daily_writes);
            row.queries = queries;
            if per_day_is_measured(days) {
                row.full_scans_per_day = Some(scans / days);
                row.rows_scanned_per_day = Some(rows / days);
            }
            advice.push(row);
        }
        if activity.is_heap == Some(true)
            && let Some(forwarded) = activity.forwarded_fetches.filter(|f| *f > 0.0)
            && let Some(f) = find(FindingRole::HeapTable)
        {
            let reason = t!("view.advisor.table.forwarded", count = format::count(forwarded), since = since);
            let mut row =
                activity.advice(TableAdviceKind::ForwardedFetches, f.id.as_str(), reason, indexes.count, daily_writes);
            row.forwarded_per_day = reading.days.filter(|d| per_day_is_measured(*d)).map(|d| forwarded / d);
            advice.push(row);
        }
        if let Some(f) = find(FindingRole::OverIndexed)
            && let Some(days) = reading.days
            && let Some(writes) = indexes.heavy_upkeep(
                days,
                table.hot_updates(),
                table.updates(),
                catalog.profile.index_write_accounting(),
            )
        {
            let reason = t!(
                "view.advisor.table.over_indexed",
                count = indexes.secondary.len().to_string(),
                how_many = reading.period.how_many(writes.total, writes.days, writes.unit(), reading.say_per_day)
            );
            advice.push(activity.advice(
                TableAdviceKind::OverIndexed,
                f.id.as_str(),
                reason,
                indexes.secondary.len(),
                table_writes_per_day(writes.total, writes.days),
            ));
        }
    }
    advice
}
