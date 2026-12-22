//! Table advice uses the same counters and thresholds as the corresponding diagnoses.
//! Only a matching finding can authorize a row in the advisor.

use std::collections::HashMap;

use culprit_check_kit::{
    counter_period::CounterWindow,
    index_findings::{table_row_writes, table_writes_per_day},
    settings::per_day_is_measured,
};
use culprit_model::{
    catalog::TableStat,
    finding::FindingRole,
    format, key,
    reports::advice::{AdviceQuery, TableAdvice, TableAdviceKind},
    t,
};

use crate::{
    indexes::{catalog::CatalogReview, scan_heavy::full_scans_measured},
    refine::{RefinableFinding, RefineTable, table_subject},
    workload_evidence::RecordedStatements,
};

use crate::table_catalog::{TableCatalogIndex, folded_key};
use culprit_model::catalog::TableMatch;

pub struct ObservedTables<'a, T> {
    rows: &'a [T],
    positions: TableCatalogIndex,
}

impl<'a, T: RefineTable> ObservedTables<'a, T> {
    pub fn new(rows: &'a [T]) -> Self {
        let positions = TableCatalogIndex::new(rows.iter().map(|row| {
            let (schema, table) = row.identity();
            folded_key(schema, table)
        }));
        Self { rows, positions }
    }

    pub(super) fn rows(&self) -> &'a [T] {
        self.rows
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    fn lookup(&self, schema: &str, table: &str) -> Option<TableMatch> {
        let (schema, table) = folded_key(schema, table);
        self.positions.lookup(Some(schema), table)
    }

    pub(super) fn unique(&self, schema: &str, table: &str) -> Option<&TableStat<T::Storage>> {
        let TableMatch::Unique(position) = self.lookup(schema, table)? else { return None };
        self.rows.get(position).map(RefineTable::table_stat)
    }

    pub(super) fn identities(&self) -> impl Iterator<Item = (&str, &str)> {
        self.rows.iter().map(RefineTable::identity)
    }

    pub(super) fn ambiguous(&self, schema: &str, table: &str) -> bool {
        self.lookup(schema, table) == Some(TableMatch::Ambiguous)
    }

    pub(super) fn roots(&self) -> impl Iterator<Item = &'a T> + '_ {
        self.rows.iter().filter(|row| {
            let table = row.table_stat();
            table.partition_of.is_none() && !self.ambiguous(&table.schema, &table.name)
        })
    }
}

fn advice_for<Storage>(
    table: &TableStat<Storage>,
    kind: TableAdviceKind,
    finding_id: &str,
    reason: String,
    indexes: usize,
    writes_per_day: Option<f64>,
) -> TableAdvice {
    TableAdvice {
        kind,
        schema: table.schema.clone(),
        table: table.name.clone(),
        rows: table.rows,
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
pub(super) fn table_advice<'a, F: RefinableFinding, P, C, V, W, T: RefineTable + 'a>(
    catalog: &CatalogReview<'_>,
    tables: impl IntoIterator<Item = &'a T>,
    findings: &[F],
    statements: &RecordedStatements<'_, P, C, V, W>,
    reading: CounterWindow,
    since: &str,
) -> Vec<TableAdvice> {
    let mut by_table = HashMap::<_, Vec<_>>::new();
    for item in findings {
        let finding = item.finding();
        if let Some(role @ (FindingRole::ScanHeavy | FindingRole::HeapTable | FindingRole::OverIndexed)) =
            item.facts().refine_role
            && let Some((schema, table)) = table_subject(item)
        {
            by_table.entry((schema, table)).or_default().push((role, finding));
        }
    }
    let mut advice = Vec::new();
    for activity in tables {
        let table = activity.table_stat();
        let Some(evidence) = by_table.get(&activity.identity()) else { continue };
        let find = |wanted| evidence.iter().find_map(|&(role, f)| (role == wanted).then_some(f));
        let indexes = catalog.indexes_on(&table.schema, &table.name, table_row_writes(table));
        let daily_writes =
            indexes.total_writes.zip(reading.days).and_then(|(total, days)| table_writes_per_day(total, days));

        if let Some(f) = find(FindingRole::ScanHeavy)
            && let Some((scans, rows, days)) =
                full_scans_measured(table.rows, table.seq_scans, table.seq_rows_read, reading.days)
        {
            let queries: Vec<_> = f
                .queries
                .iter()
                .filter_map(|r| statements.query(&r.id))
                .map(|q| culprit_check_kit::index_findings::advice_query(statements.workload, q))
                .collect();
            let reason = scan_reason(reading, scans, rows, days, &queries);
            let mut row =
                advice_for(table, TableAdviceKind::ScanHeavy, f.id.as_str(), reason, indexes.count, daily_writes);
            row.queries = queries;
            if per_day_is_measured(days) {
                row.full_scans_per_day = Some(scans / days);
                row.rows_scanned_per_day = Some(rows / days);
            }
            advice.push(row);
        }
        if table.is_heap == Some(true)
            && let Some(forwarded) = table.forwarded_fetches.filter(|f| *f > 0.0)
            && let Some(f) = find(FindingRole::HeapTable)
        {
            let reason = t!("view.advisor.table.forwarded", count = format::count(forwarded), since = since);
            let mut row = advice_for(
                table,
                TableAdviceKind::ForwardedFetches,
                f.id.as_str(),
                reason,
                indexes.count,
                daily_writes,
            );
            row.forwarded_per_day = reading.days.filter(|d| per_day_is_measured(*d)).map(|d| forwarded / d);
            advice.push(row);
        }
        if let Some(f) = find(FindingRole::OverIndexed)
            && let Some(days) = reading.days
            && let Some(writes) = indexes.heavy_upkeep(
                days,
                activity.hot_updates(),
                table.updates,
                catalog.profile.index_write_accounting(),
            )
        {
            let reason = t!(
                "view.advisor.table.over_indexed",
                count = format::digits(indexes.secondary.len().to_string()),
                how_many = reading.period.how_many(writes.total, writes.days, writes.unit(), reading.say_per_day)
            );
            advice.push(advice_for(
                table,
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

#[cfg(test)]
mod tests;
