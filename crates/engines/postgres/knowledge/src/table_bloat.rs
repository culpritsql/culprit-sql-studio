//! PostgreSQL heap space, partition capacity, and time-correlated access in the admitted catalog.

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, Scan, Verdict, Wording, Words,
    evidence::Requirement, partition_tail::ExpiringPartition, severity_score as base_score, workload_finding::number,
};
use culprit_model::catalog::{IndexStat, TableStat};
use culprit_model::finding::{Category, Confidence, FindingBloat, FindingFacts, FindingRole, Subject, SubjectKind};
use culprit_model::snapshot::SnapshotBaseFields;
use culprit_model::{CheckId, Fix, Result, Severity, Unit, format, key, t};

const MB: f64 = 1024.0 * 1024.0;
const GB: f64 = 1024.0 * MB;

pub struct TableBloatDiagnosis {
    declaration: CheckDecl,
    partitions: Contributed<Vec<ExpiringPartition>>,
}

impl TableBloatDiagnosis {
    pub fn bind(partitions: Contributed<Vec<ExpiringPartition>>) -> Self {
        let mut declaration =
            CheckDecl::new(CheckId::parse("table-bloat").expect("declared check ID"), Category::Maintenance);
        declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
        declaration.refine_role = Some(FindingRole::TableBloat);
        declaration.requires = &[Requirement::Observed(|scan| {
            scan.base()
                .fields()
                .tables
                .iter()
                .any(|table| table.storage.as_ref().is_some_and(|storage| storage.bloat_bytes.is_some()))
        })];
        Self { declaration, partitions }
    }
}

impl Diagnosis for TableBloatDiagnosis {
    type Case<'s> = TableBloat<'s>;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let partitions = scan.contribution(&self.partitions)?;
        Ok(cases(scan.base().fields(), partitions).into_iter().map(evidence).collect())
    }

    fn verdict(&self, case: &TableBloat<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &TableBloat<'_>) -> Words {
        words(case, |schema, table| wording.qualified_name(&[schema, table]), |ident| wording.quote_identifier(ident))
    }
}

culprit_check_kit::diagnose!(TableBloatDiagnosis);

pub fn dead_share(dead_rows: Option<f64>, live_rows: Option<f64>) -> Option<f64> {
    let dead = dead_rows.filter(|dead| *dead > 0.0)?;
    Some(dead / (dead + live_rows.unwrap_or(0.0).max(0.0)))
}

fn table_heap_bytes(t: &TableStat) -> Option<f64> {
    t.data_bytes.or(t.total_bytes).filter(|b| *b > 0.0)
}

/// Dead rows explain the estimated empty space when their share of the row versions is at least this part of its
/// share: the estimate is good to tens of percent.
pub const DEAD_EXPLAINS_BLOAT: f64 = 0.9;

/// What table-bloat finds: a table that is mostly empty space, a DEFAULT partition that holds rows, a range-partitioned
/// table about to run out of partitions, or a large B-tree a BRIN index could replace.
#[derive(Clone)]
pub enum TableBloat<'s> {
    Bloated(Bloated<'s>),
    DefaultPartition(DefaultPartition<'s>),
    Expiring(ExpiringPartition),
    Brin(BrinCandidate<'s>),
}

impl TableBloat<'_> {
    fn severity(&self) -> Severity {
        match self {
            TableBloat::Bloated(b) => b.severity,
            TableBloat::DefaultPartition(d) => d.severity,
            TableBloat::Expiring(e) => e.severity,
            TableBloat::Brin(b) => b.severity,
        }
    }
}

/// A table estimated 40% or more empty space (100 MB or more), or 30% of a gigabyte or more.
#[derive(Clone)]
pub struct Bloated<'s> {
    table: &'s TableStat,
    bloat: f64,
    size: f64,
    share: f64,
    /// The share of its row versions that are dead, when they explain the empty space: VACUUM is the fix.
    dead: Option<f64>,
    severity: Severity,
}

/// A DEFAULT partition holding 100,000 rows or 100 MB or more.
#[derive(Clone)]
pub struct DefaultPartition<'s> {
    table: &'s TableStat,
    parent: &'s str,
    rows: f64,
    size: f64,
    severity: Severity,
}

/// A large single-column B-tree on an append-only table's time column, which a BRIN index could replace.
#[derive(Clone)]
pub struct BrinCandidate<'s> {
    table: &'s TableStat,
    index: &'s IndexStat,
    column: &'s str,
    rows: f64,
    size: f64,
    index_bytes: f64,
    inserts: f64,
    changes: f64,
    severity: Severity,
}

fn cases<'s>(snapshot: &'s SnapshotBaseFields, partitions: &[ExpiringPartition]) -> Vec<TableBloat<'s>> {
    let mut bloated: Vec<Bloated<'_>> = snapshot
        .tables
        .iter()
        .filter_map(|t| {
            let bloat = t.storage.as_ref()?.bloat_bytes?;
            let size = table_heap_bytes(t)?;
            let share = (bloat / size).min(1.0);
            ((bloat >= 100.0 * MB && share >= 0.4) || (bloat >= GB && share >= 0.3)).then_some((t, bloat, size, share))
        })
        .map(|(table, bloat, size, share)| {
            // The estimate counts every byte beyond the live rows, dead rows VACUUM hasn't cleared yet included. When
            // they account for it, VACUUM is the fix, not a rewrite.
            let dead = dead_share(table.dead_rows, table.rows).filter(|d| *d >= share * DEAD_EXPLAINS_BLOAT);
            let severity = if bloat >= GB && dead.is_none() { Severity::Medium } else { Severity::Low };
            Bloated { table, bloat, size, share, dead, severity }
        })
        .collect();
    bloated.sort_by(|a, b| base_score(b.severity).total_cmp(&base_score(a.severity)));
    bloated.truncate(5);
    let mut cases: Vec<TableBloat<'_>> = bloated.into_iter().map(TableBloat::Bloated).collect();
    cases.extend(default_partitions(snapshot).into_iter().map(TableBloat::DefaultPartition));
    cases.extend(partitions.iter().cloned().map(TableBloat::Expiring));
    cases.extend(brin_opportunities(snapshot).into_iter().map(TableBloat::Brin));
    cases.sort_by(|a, b| base_score(b.severity()).total_cmp(&base_score(a.severity())));
    cases
}

fn verdict(case: &TableBloat<'_>) -> Verdict {
    Verdict {
        category: Category::Maintenance,
        severity: case.severity(),
        confidence: match case {
            TableBloat::DefaultPartition(_) | TableBloat::Expiring(_) => Confidence::High,
            TableBloat::Bloated(_) | TableBloat::Brin(_) => Confidence::Medium,
        },
        actionability: Default::default(),
    }
}

fn evidence(case: TableBloat<'_>) -> Decision<TableBloat<'_>> {
    let (key, kind, name, metrics, bloat) = match &case {
        TableBloat::Bloated(row) => {
            let name = row.table.qualified();
            (
                name.clone(),
                SubjectKind::Table,
                name,
                vec![
                    number(key!("check.table_bloat.metric.empty"), row.bloat, Unit::Bytes),
                    number(key!("check.table_bloat.metric.size"), row.size, Unit::Bytes),
                    number(key!("check.table_bloat.metric.share"), row.share, Unit::Ratio),
                ],
                Some(FindingBloat { bytes: row.bloat, share: row.share }),
            )
        }
        TableBloat::DefaultPartition(row) => {
            let name = row.table.qualified();
            let metrics = [
                (row.rows > 0.0).then(|| number(key!("check.table_bloat.default.metric.rows"), row.rows, Unit::Rows)),
                (row.size > 0.0).then(|| number(key!("common.metric.size"), row.size, Unit::Bytes)),
            ]
            .into_iter()
            .flatten()
            .collect();
            (format!("default-partition:{name}"), SubjectKind::Table, name, metrics, None)
        }
        TableBloat::Expiring(row) => (
            format!("expiring-partition:{}", row.parent),
            SubjectKind::Table,
            row.parent.clone(),
            vec![
                number(key!("check.table_bloat.partition.metric.partitions"), row.parts as f64, Unit::Count),
                number(key!("check.table_bloat.partition.metric.days"), row.days_remaining.max(0.0), Unit::Days),
            ],
            None,
        ),
        TableBloat::Brin(row) => {
            let name = format!("{}.{}", row.table.qualified(), row.index.name);
            (
                format!("brin-candidate:{name}"),
                SubjectKind::Index,
                name,
                vec![
                    number(key!("check.table_bloat.brin.metric.index_size"), row.index_bytes, Unit::Bytes),
                    number(key!("check.table_bloat.brin.metric.rows"), row.rows, Unit::Rows),
                    number(key!("check.table_bloat.brin.metric.inserts"), row.inserts, Unit::Rows),
                ],
                None,
            )
        }
    };
    Decision {
        subject_key: key,
        subject: Subject { kind, name },
        evidence: Evidence { metrics, ..Default::default() },
        facts: FindingFacts { bloat, ..Default::default() },
        rate_basis: Default::default(),
        tense: Default::default(),
        case,
    }
}

fn words(case: &TableBloat<'_>, qualified: impl Fn(&str, &str) -> String, quote: impl Fn(&str) -> String) -> Words {
    match case {
        TableBloat::Bloated(row) => bloated_words(row, qualified),
        TableBloat::DefaultPartition(row) => default_partition_words(row),
        TableBloat::Expiring(row) => culprit_check_kit::partition_tail::expiring_partition_words(row),
        TableBloat::Brin(row) => brin_words(row, qualified, quote),
    }
}

fn bloated_words(b: &Bloated<'_>, qualified: impl Fn(&str, &str) -> String) -> Words {
    let Bloated { table: t, bloat, size, share, dead, .. } = *b;
    let mut words = Words {
        title: t!(
            "check.table_bloat.title",
            table = &t.name,
            share = format::percent(share),
            bloat = format::bytes(bloat)
        ),
        ..Words::default()
    };
    let mut summary = vec![t!(
        "check.table_bloat.summary.estimate",
        table = &t.name,
        needed = format::bytes((size - bloat).max(0.0)),
        size = format::bytes(size)
    )];
    if let Some(d) = dead {
        summary.push(t!("check.table_bloat.summary.dead", share = format::percent(d)));
    }
    words.summary = summary.join(" ");
    words.impact_label = t!("check.table_bloat.impact", bloat = format::bytes(bloat));
    words.metric_labels = vec![
        t!("check.table_bloat.metric.empty"),
        t!("check.table_bloat.metric.size"),
        t!("check.table_bloat.metric.share"),
    ];
    let target = qualified(&t.schema, &t.name);
    words.fix = Some(if dead.is_some() {
        Fix {
            summary: t!("check.table_bloat.fix.vacuum"),
            sql: Some(format!("VACUUM (ANALYZE) {target};")),
            cost: Some(t!("check.table_bloat.fix.vacuum_cost")),
        }
    } else {
        Fix {
            summary: t!("check.table_bloat.fix.rewrite"),
            sql: Some(format!(
                "-- Exact numbers (needs the pgstattuple extension)\nSELECT * FROM pgstattuple('{}');\n-- Rewrite offline: blocks reads and writes until it finishes\n-- VACUUM (FULL, ANALYZE) {target};",
                target.replace('\'', "''")
            )),
            cost: Some(t!("check.table_bloat.fix.rewrite_cost")),
        }
    });
    words.verify = vec![t!("check.table_bloat.verify")];
    words
}

fn is_time_series_column(snapshot: &SnapshotBaseFields, schema: &str, table: &str, col_name: &str) -> bool {
    if col_name.is_empty() || !col_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    if snapshot.columns.iter().any(|c| {
        c.schema == schema
            && c.table == table
            && c.name.eq_ignore_ascii_case(col_name)
            && (c.data_type.to_ascii_lowercase().contains("timestamp") || c.data_type.eq_ignore_ascii_case("date"))
    }) {
        return true;
    }
    matches!(
        col_name.to_ascii_lowercase().as_str(),
        "created_at" | "inserted_at" | "occurred_at" | "logged_at" | "recorded_at" | "event_time" | "timestamp"
    )
}

fn default_partitions(snapshot: &SnapshotBaseFields) -> Vec<DefaultPartition<'_>> {
    snapshot
        .tables
        .iter()
        .filter_map(|t| {
            let parent = t.partition_of.as_deref()?;
            let is_default = t.storage.as_ref().is_some_and(|s| s.is_default_partition());
            if !is_default {
                return None;
            }
            let rows = t.rows.or_else(|| t.storage.as_ref().and_then(|s| s.planner_rows)).unwrap_or(0.0);
            let size = table_heap_bytes(t).unwrap_or(0.0);
            if rows < 100_000.0 && size < 100.0 * MB {
                return None;
            }
            let severity = if rows >= 1_000_000.0 || size >= GB { Severity::Medium } else { Severity::Low };
            Some(DefaultPartition { table: t, parent, rows, size, severity })
        })
        .collect()
}

fn default_partition_words(d: &DefaultPartition<'_>) -> Words {
    let DefaultPartition { table: t, parent, rows, size, .. } = *d;
    let mut words = Words::default();
    let (count, bytes) = (format::count(rows), format::bytes(size));
    words.title = if size > 0.0 {
        t!("check.table_bloat.default.title_size", name = &t.name, rows = &count, size = &bytes)
    } else {
        t!("check.table_bloat.default.title", name = &t.name, rows = &count)
    };
    words.impact_label = if size > 0.0 {
        t!("check.table_bloat.default.impact_size", size = &bytes)
    } else {
        t!("check.table_bloat.default.impact_rows", rows = &count)
    };
    words.summary = if size > 0.0 {
        t!("check.table_bloat.default.summary_size", name = &t.name, parent = parent, rows = &count, size = &bytes)
    } else {
        t!("check.table_bloat.default.summary", name = &t.name, parent = parent, rows = &count)
    };
    if rows > 0.0 {
        words.metric_labels.push(t!("check.table_bloat.default.metric.rows"));
    }
    if size > 0.0 {
        words.metric_labels.push(t!("common.metric.size"));
    }
    words.fix = Some(Fix {
        summary: t!("check.table_bloat.default.fix", parent = parent, name = &t.name),
        sql: None,
        cost: Some(t!("check.table_bloat.default.fix_cost")),
    });
    words.verify = vec![t!("check.table_bloat.default.verify", name = &t.name)];
    words
}

fn brin_opportunities(snapshot: &SnapshotBaseFields) -> Vec<BrinCandidate<'_>> {
    let mut out = Vec::new();
    for t in &snapshot.tables {
        let rows = t.rows.or_else(|| t.storage.as_ref().and_then(|s| s.planner_rows)).unwrap_or(0.0);
        let size = table_heap_bytes(t).unwrap_or(0.0);
        if !rows.is_finite() || !size.is_finite() || rows < 5_000_000.0 || size < 500.0 * MB {
            continue;
        }
        let table_qual = t.qualified();
        // Skip partitioned parent tables (where CREATE INDEX CONCURRENTLY is invalid in PostgreSQL).
        if snapshot.tables.iter().any(|child| child.partition_of.as_deref() == Some(table_qual.as_str()))
            || t.storage.as_ref().is_some_and(|s| !s.partition_bounds().is_empty() && t.partition_of.is_none())
        {
            continue;
        }
        let inserts = t.inserts.unwrap_or(0.0);
        let updates = t.updates.unwrap_or(0.0);
        let deletes = t.deletes.unwrap_or(0.0);
        if !inserts.is_finite()
            || !updates.is_finite()
            || !deletes.is_finite()
            || inserts < 0.0
            || updates < 0.0
            || deletes < 0.0
        {
            continue;
        }
        let total_writes = inserts + updates + deletes;
        if !total_writes.is_finite() || total_writes < 100_000.0 || (updates + deletes) / total_writes > 0.02 {
            continue;
        }
        if t.dead_rows.unwrap_or(0.0) / rows > 0.02 {
            continue;
        }
        for idx in &snapshot.indexes {
            if idx.schema != t.schema || idx.table != t.name {
                continue;
            }
            // Skip unique/PK/disabled/partial/covering/custom-opclass/partitioned or unused indexes (which unused-index handles).
            if idx.is_unique
                || idx.is_primary_key
                || idx.is_disabled
                || idx.filter.is_some()
                || !idx.include.is_empty()
                || idx.opclasses.is_some()
                || idx.partition_of.is_some()
                || idx.reads == Some(0.0)
                || idx.columns.len() != 1
                || (!idx.kind.is_empty() && !idx.kind.eq_ignore_ascii_case("btree"))
            {
                continue;
            }
            let Some(idx_bytes) = idx.size_bytes.filter(|b| b.is_finite() && *b >= 100.0 * MB) else {
                continue;
            };
            let col_name = culprit_model::dialect::grammar::strip_direction(&idx.columns[0]);
            if !is_time_series_column(snapshot, &t.schema, &t.name, col_name) {
                continue;
            }
            let has_brin = snapshot.indexes.iter().any(|other| {
                other.schema == t.schema
                    && other.table == t.name
                    && other.kind.eq_ignore_ascii_case("brin")
                    && other.key_names().first().is_some_and(|k| k.eq_ignore_ascii_case(col_name))
            });
            if has_brin {
                continue;
            }
            out.push(BrinCandidate {
                table: t,
                index: idx,
                column: col_name,
                rows,
                size,
                index_bytes: idx_bytes,
                inserts,
                changes: updates + deletes,
                severity: if idx_bytes >= GB { Severity::Medium } else { Severity::Low },
            });
        }
    }
    out
}

fn brin_words(
    b: &BrinCandidate<'_>,
    qualified: impl Fn(&str, &str) -> String,
    quote: impl Fn(&str) -> String,
) -> Words {
    let BrinCandidate { table: t, index: idx, column: col_name, rows, size, index_bytes, inserts, changes, .. } = *b;
    let mut words = Words::default();
    let index_size = format::bytes(index_bytes);
    words.title = t!("check.table_bloat.brin.title", index = &idx.name, table = &t.name, size = &index_size);
    words.impact_label = t!("check.table_bloat.brin.impact", size = &index_size);
    words.summary = t!(
        "check.table_bloat.brin.summary",
        table = &t.name,
        rows = format::count(rows),
        size = format::bytes(size),
        share = format::percent(inserts / (inserts + changes)),
        inserts = format::count(inserts),
        changes = format::count(changes),
        index = &idx.name,
        index_size = &index_size,
        column = col_name
    );
    words.metric_labels = vec![
        t!("check.table_bloat.brin.metric.index_size"),
        t!("check.table_bloat.brin.metric.rows"),
        t!("check.table_bloat.brin.metric.inserts"),
    ];
    let target = qualified(&t.schema, &t.name);
    let brin_name = quote(&format!("ix_{}_{}_brin", t.name, col_name));
    let quoted_col = quote(col_name);
    words.fix = Some(Fix {
        summary: t!("check.table_bloat.brin.fix", column = col_name, index = &idx.name),
        sql: Some(format!("CREATE INDEX CONCURRENTLY {brin_name} ON {target} USING brin ({quoted_col});")),
        cost: Some(t!("check.table_bloat.brin.fix_cost")),
    });
    words.verify = vec![t!("check.table_bloat.brin.verify", brin = brin_name.trim_matches('"'), index = &idx.name)];
    words
}
