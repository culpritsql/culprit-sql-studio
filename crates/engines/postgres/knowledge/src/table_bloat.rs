//! PostgreSQL heap space, partition capacity, and time-correlated access in the admitted catalog.

mod brin;
use crate::PostgresCheck;
use crate::checks::{DefaultPartition, default_partition};
use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, Scan, Verdict, Wording, Words,
    WorstCases,
    evidence::requirements::{Requirement, TableMeasure},
    partition_tail::ExpiringPartition,
    severity_score as base_score,
    workload_finding::number,
};
use culprit_model::catalog::{IndexStat, TableStat};
use culprit_model::finding::{
    CatalogObjectRef, Category, Confidence, FindingBloat, FindingFacts, FindingRole, Subject, SubjectKind,
};
use culprit_model::snapshot::SnapshotBaseFields;
use culprit_model::{Fix, Result, Severity, Unit, format, key, t};
use std::sync::LazyLock;

const MB: f64 = 1024.0 * 1024.0;
const GB: f64 = 1024.0 * MB;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        PostgresCheck::TableBloat,
        Category::Maintenance,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::Tables(TableMeasure::Bloat)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.table_bloat.info.title"),
            description: culprit_model::t!("check.table_bloat.info.description"),
        },
    );
    declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
    declaration.refine_role = Some(FindingRole::TableBloat);
    declaration
});

pub struct TableBloatDiagnosis {
    partitions: Contributed<Vec<ExpiringPartition>>,
}

impl TableBloatDiagnosis {
    pub fn bind(partitions: Contributed<Vec<ExpiringPartition>>) -> Self {
        Self { partitions }
    }
}

impl Diagnosis for TableBloatDiagnosis {
    type Case<'s> = TableBloat<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn list(&self, case: &Self::Case<'_>) -> Option<WorstCases> {
        matches!(case, TableBloat::Bloated(_)).then_some(WorstCases::first(5))
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let partitions = scan.contribution(&self.partitions)?;
        Ok(cases(scan.base().fields(), partitions).into_iter().map(evidence).collect())
    }

    fn verdict(&self, case: &TableBloat<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &TableBloat<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(TableBloatDiagnosis);

pub use culprit_check_kit::table_advice::dead_share;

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
    fn catalog_refs(&self) -> Vec<CatalogObjectRef> {
        match self {
            Self::Bloated(row) => vec![row.table.into()],
            Self::DefaultPartition(row) => vec![row.table.into()],
            Self::Expiring(_) => Vec::new(),
            Self::Brin(row) => {
                let mut refs = vec![row.table.into(), row.index.into()];
                if let brin::TemporalKey::Observed(column) = row.column {
                    refs.push(column.into());
                }
                refs
            }
        }
    }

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

/// A large single-column B-tree on an append-only table's time column, which a BRIN index could replace.
#[derive(Clone)]
pub struct BrinCandidate<'s> {
    table: &'s TableStat,
    index: &'s IndexStat,
    column: brin::TemporalKey<'s>,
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
            // Uncounted dead rows could be all of it.
            let rewrite = table.dead_rows.is_some() && dead.is_none();
            let severity = if bloat >= GB && rewrite { Severity::Medium } else { Severity::Low };
            Bloated { table, bloat, size, share, dead, severity }
        })
        .collect();
    bloated.sort_by(|a, b| base_score(b.severity).total_cmp(&base_score(a.severity)));
    let mut cases: Vec<TableBloat<'_>> = bloated.into_iter().map(TableBloat::Bloated).collect();
    cases.extend(
        snapshot
            .tables
            .iter()
            .filter_map(|table| default_partition(table, table_heap_bytes(table)))
            .map(TableBloat::DefaultPartition),
    );
    cases.extend(partitions.iter().cloned().map(TableBloat::Expiring));
    cases.extend(brin::opportunities(snapshot).into_iter().map(TableBloat::Brin));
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
                (row.heap_bytes > 0.0).then(|| number(key!("common.metric.size"), row.heap_bytes, Unit::Bytes)),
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
        facts: FindingFacts {
            bloat,
            catalog_refs: case.catalog_refs(),
            fix_kind: matches!(case, TableBloat::Brin(_)).then_some(culprit_model::finding::FixActionKind::CreateIndex),
            ..Default::default()
        },
        rate_basis: Default::default(),
        tense: Default::default(),
        case,
    }
}

fn words(case: &TableBloat<'_>) -> Words {
    match case {
        TableBloat::Bloated(row) => bloated_words(row),
        TableBloat::DefaultPartition(row) => default_partition_words(row),
        TableBloat::Expiring(row) => culprit_check_kit::partition_tail::expiring_partition_words(row),
        TableBloat::Brin(row) => brin_words(row),
    }
}

fn bloated_words(b: &Bloated<'_>) -> Words {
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
    words.fix = Some(if dead.is_some() {
        Fix {
            summary: t!("check.table_bloat.fix.vacuum"),
            sql: Some(crate::maintenance_advice::vacuum(t, None)),
            cost: Some(t!("check.table_bloat.fix.vacuum_cost")),
        }
    } else {
        Fix {
            summary: t!("check.table_bloat.fix.rewrite"),
            sql: crate::maintenance_advice::measure_heap(t),
            cost: Some(t!("check.table_bloat.fix.rewrite_cost")),
        }
    });
    words.verify = vec![t!("check.table_bloat.verify")];
    words
}

fn default_partition_words(d: &DefaultPartition<'_>) -> Words {
    let DefaultPartition { table: t, parent, rows, heap_bytes: size, .. } = *d;
    let mut words = d.words();
    words.impact_label = if size > 0.0 {
        t!("check.table_bloat.default.impact_size", size = format::bytes(size))
    } else {
        t!("check.table_bloat.default.impact_rows", rows = format::count(rows))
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

fn brin_words(b: &BrinCandidate<'_>) -> Words {
    let BrinCandidate { table: t, index: idx, column, rows, size, index_bytes, inserts, changes, .. } = *b;
    let col_name = column.name();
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
    let brin_name = format!("ix_{}_{}_brin", t.name, col_name);
    words.fix = Some(Fix {
        summary: t!("check.table_bloat.brin.fix", column = col_name, index = &idx.name),
        sql: Some(crate::maintenance_advice::brin(t, &brin_name, col_name)),
        cost: Some(t!("check.table_bloat.brin.fix_cost")),
    });
    words.verify = vec![t!("check.table_bloat.brin.verify", brin = brin_name.trim_matches('"'), index = &idx.name)];
    words
}
