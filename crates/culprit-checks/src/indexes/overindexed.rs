use super::*;
use culprit_check_kit::evidence::requirements::{Requirement, TableMeasure};
use culprit_model::catalog::TableStat;
use culprit_model::{IndexWriteAccounting, format};

const MANY_INDEXES: usize = 7;

/// Writes a day that make many secondary indexes a cost worth a finding: statements on SQL Server, rows elsewhere
/// (see [`IndexWrites`]). A statement writes at least a row, so the bar is never looser on SQL Server.
const MANY_WRITES_A_DAY: f64 = 50_000.0;

/// The writes to a table that maintain its secondary indexes, since its counters started, and what the count counts.
pub(crate) struct IndexWrites {
    pub total: f64,
    pub days: f64,
    /// SQL Server counts write statements on the clustered index (`user_updates`), whatever rows each touched;
    /// PostgreSQL and MySQL count rows.
    pub statements: bool,
}

impl IndexWrites {
    /// The counted noun's key: write statements on SQL Server, rows written elsewhere.
    pub fn unit(&self) -> &'static str {
        if self.statements { key!("common.noun.write_statement") } else { key!("common.noun.row_written") }
    }
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::OverIndexed,
        Category::Indexes,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::IndexCatalog, Requirement::Tables(TableMeasure::Writes)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.over_indexed.info.title"),
            description: culprit_model::t!("check.over_indexed.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration.capabilities = &[Capability::TableStats];
    declaration.refine_role = Some(culprit_model::finding::FindingRole::OverIndexed);
    declaration
});

pub struct OverIndexed<'s> {
    period: CounterPeriod,
    cleanup: Vec<IndexCleanup>,
    table: &'s TableStat,
    /// Its secondary indexes that writes maintain.
    secondary: usize,
    writes: IndexWrites,
    /// The writes are said a day (over 20 hours of counters), otherwise as counted.
    measured: bool,
    /// What each write does to the indexes, as the engine keeps them.
    upkeep: IndexWriteAccounting,
    /// Those nothing reads, a wider one covers, or that are hidden or invalid and still maintained: where to start.
    idle: Vec<&'s IndexStat>,
    /// Whether each of them was seen being read. An index that isn't idle may still have no counted reads.
    all_read: bool,
    severity: Severity,
    score: f64,
    confidence: Confidence,
}

pub(super) fn decide<'s>(o: OverIndexed<'s>) -> Decision<IndexCase<OverIndexed<'s>>> {
    let t = o.table;
    let w = &o.writes;
    let (total, days) = (w.total, w.days);
    let writes = total / days;
    let table_name = t.qualified();
    let mut decision = IndexDecision::new(&table_name, subject(SubjectKind::Table, &table_name));
    decision.facts.catalog_refs = vec![t.into()];
    decision.severity = o.severity;
    decision.confidence = o.confidence;
    decision.evidence.impact.score = ScoreBasis::Explicit(o.score);
    decision.rate_basis = counter_rate_basis(o.measured, days);
    decision.metrics.push(IndexMetric::said(
        key!("check.over_indexed.metric.secondary"),
        o.secondary as f64,
        Unit::Count,
    ));
    decision.metrics.push(match (w.statements, o.measured) {
        (true, true) => IndexMetric::said(key!("check.over_indexed.metric.statements_per_day"), writes, Unit::Count),
        (false, true) => IndexMetric::said(key!("check.over_indexed.metric.rows_per_day"), writes, Unit::Count),
        (true, false) => IndexMetric::said(key!("check.over_indexed.metric.statements"), total, Unit::Count),
        (false, false) => IndexMetric::said(key!("check.over_indexed.metric.rows"), total, Unit::Count),
    });
    decision.metrics.push(IndexMetric::said(key!("check.over_indexed.metric.idle"), o.idle.len() as f64, Unit::Count));
    decision.facts.fix_kind = shared_cleanup_role(o.cleanup.iter());
    decision.finish(o)
}

pub(super) fn word_over_indexed(o: &OverIndexed<'_>, profile: &culprit_model::Profile) -> Words {
    let t = o.table;
    let w = &o.writes;
    let (total, days) = (w.total, w.days);
    let writes = total / days;
    let count = format::digits(o.secondary.to_string());
    let table_name = t.qualified();
    let mut words = Words {
        title: t!(
            "check.over_indexed.title",
            table = &t.name,
            count = &count,
            how_many = o.period.how_many(total, days, w.unit(), o.measured)
        ),
        ..Words::default()
    };
    let index_writes = |noun: &str| o.period.how_many(total * o.secondary as f64, days, noun, o.measured);
    let upkeep = match o.upkeep {
        IndexWriteAccounting::Statements => t!(
            "check.over_indexed.summary.upkeep_statements",
            table = &table_name,
            count = &count,
            how_many = o.period.how_many(total, days, w.unit(), o.measured)
        ),
        IndexWriteAccounting::NonHotRows => t!(
            "check.over_indexed.summary.upkeep_entries",
            table = &table_name,
            count = &count,
            how_many = index_writes(key!("common.noun.index_entry"))
        ),
        IndexWriteAccounting::Changes => t!(
            "check.over_indexed.summary.upkeep_changes",
            table = &table_name,
            count = &count,
            how_many = index_writes(key!("common.noun.index_change"))
        ),
    };
    let start = match o.idle.as_slice() {
        [] => o.all_read.then(|| t!("check.over_indexed.summary.all_read")),
        [one] => Some(t!("check.over_indexed.summary.one_idle", index = &one.name)),
        many => Some(t!(
            "check.over_indexed.summary.idle",
            count = format::digits(many.len().to_string()),
            indexes = format::list(&many.iter().map(|i| i.name.clone()).collect::<Vec<_>>())
        )),
    };
    words.summary = std::iter::once(upkeep).chain(start).collect::<Vec<_>>().join(" ");
    set_label(
        &mut words,
        match (w.statements, o.measured) {
            (true, true) => {
                t!("check.over_indexed.impact.statements_per_day", count = &count, writes = format::count(writes))
            }
            (false, true) => {
                t!("check.over_indexed.impact.rows_per_day", count = &count, writes = format::count(writes))
            }
            (true, false) => t!("check.over_indexed.impact.statements", count = &count, writes = format::count(total)),
            (false, false) => t!("check.over_indexed.impact.rows", count = &count, writes = format::count(total)),
        },
    );
    words.fix = Some(Fix {
        summary: if o.idle.is_empty() {
            t!("check.over_indexed.fix.review")
        } else if o.idle.iter().all(|i| i.is_disabled) {
            advise(&o.cleanup, t!("check.over_indexed.fix.drop_hidden"))
        } else {
            advise(&o.cleanup, t!("check.over_indexed.fix.hide"))
        },
        sql: cleanup_script(&o.cleanup, profile),
        cost: None,
    });
    words.verify = vec![t!("check.over_indexed.verify", table = &t.name)];
    words
}

impl IndexWrites {
    fn observed(
        total: f64,
        days: f64,
        hot: Option<f64>,
        updates: Option<f64>,
        accounting: IndexWriteAccounting,
    ) -> Self {
        let hot = if accounting == IndexWriteAccounting::NonHotRows {
            hot.unwrap_or(0.0).min(updates.unwrap_or(0.0))
        } else {
            0.0
        };
        Self { total: (total - hot).max(0.0), days, statements: accounting == IndexWriteAccounting::Statements }
    }
}

/// All indexes contribute to the displayed count. Only maintained secondary indexes
/// participate in the write-upkeep threshold, and the first storage counter takes precedence.
pub(crate) struct TableIndexes {
    pub count: usize,
    pub total_writes: Option<f64>,
    pub secondary: Vec<usize>,
}

impl CatalogReview<'_> {
    pub(crate) fn indexes_on(&self, schema: &str, table: &str, row_writes: Option<f64>) -> TableIndexes {
        let mut count = 0;
        let mut primary = None;
        let mut secondary = Vec::new();
        for (position, row) in self.rows.iter().enumerate() {
            if !row.index.schema.eq_ignore_ascii_case(schema) || !row.index.table.eq_ignore_ascii_case(table) {
                continue;
            }
            count += 1;
            if row.index.is_primary_key || row.index.is_clustered {
                primary.get_or_insert(row.index.writes);
            } else if row.index.maintained.unwrap_or(!row.index.is_disabled) {
                secondary.push(position);
            }
        }
        TableIndexes { count, total_writes: primary.flatten().or(row_writes), secondary }
    }
}

impl TableIndexes {
    pub(crate) fn heavy_upkeep(
        &self,
        days: f64,
        hot_updates: Option<f64>,
        updates: Option<f64>,
        accounting: IndexWriteAccounting,
    ) -> Option<IndexWrites> {
        if self.secondary.len() < MANY_INDEXES {
            return None;
        }
        let writes = IndexWrites::observed(self.total_writes?, days, hot_updates, updates, accounting);
        (writes.total / days >= MANY_WRITES_A_DAY).then_some(writes)
    }
}

pub(super) fn cases<'a>(
    base: &'a SnapshotBase,
    profile: &culprit_model::profile::Profile,
    reading: CounterWindow,
    catalog: &CatalogReview<'a>,
    cleanup: impl Fn(usize) -> IndexCleanup,
) -> Vec<Decision<IndexCase<OverIndexed<'a>>>> {
    let fields = base.fields();
    let rows = &catalog.rows;
    let accounting = profile.index_write_accounting();
    let invalid = profile
        .server_policy(&fields.server)
        .is_ok_and(|policy| profile.inactive_index_state(policy) == culprit_model::IndexState::Invalid);
    let mut cases = Vec::new();
    for table in fields.tables.iter().filter(|table| table.partition_of.is_none()) {
        let reading = reading.of_table(Some(table), fields.taken_at.as_str());
        let Some(days) = reading.days else { continue };
        let row_writes = culprit_check_kit::index_findings::table_row_writes(table);
        let indexes = catalog.indexes_on(&table.schema, &table.name, row_writes);
        let hot_updates = table.storage.as_ref().and_then(|storage| storage.hot_updates);
        let Some(writes) = indexes.heavy_upkeep(days, hot_updates, table.updates, accounting) else { continue };
        let per_day = writes.total / days;
        let idle: Vec<_> = indexes
            .secondary
            .iter()
            .filter_map(|pos| {
                let row = &rows[*pos];
                let since = fields.taken_at.as_str();
                let redundant = catalog.covered().iter().any(|(i, _)| {
                    let key = &rows[*i];
                    key.identity() == row.identity()
                });
                let may_remove = catalog.usage.proves_unused(row.index, since)
                    || redundant
                    || (row.index.is_disabled
                        && super::catalog::may_go(row.index)
                        && row.index.maintained == Some(true)
                        && !row.index.is_unique
                        && !super::catalog::too_new(row.index, since)
                        && (invalid || row.index.reads == Some(0.0)));
                may_remove.then_some(*pos)
            })
            .collect();
        let severity = if idle.is_empty() { Severity::Low } else { Severity::Medium };
        cases.push(decide(OverIndexed {
            period: reading.period,
            cleanup: idle.iter().copied().map(&cleanup).collect(),
            table,
            secondary: indexes.secondary.len(),
            all_read: indexes.secondary.iter().all(|pos| rows[*pos].index.reads.is_some_and(|reads| reads > 0.0)),
            writes,
            measured: reading.say_per_day,
            upkeep: accounting,
            severity,
            score: severity_score(severity) + (per_day.log10() - 4.0).max(0.0) * 3.0,
            confidence: if idle.is_empty() { Confidence::Low } else { Confidence::Medium },
            idle: idle.into_iter().map(|position| &fields.indexes[position]).collect(),
        }));
    }
    cases
}

#[cfg(test)]
mod tests;
