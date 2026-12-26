//! Say when a table of a ClickHouse server has so many active parts that inserts wait, or soon fail, and who writes them.

use std::{collections::BTreeMap, sync::LazyLock};

use culprit_check_kit::{
    Applicability, CheckDecl, CheckText, Contributed, Decision, Diagnosis, Evidence, Scan, Verdict, Wording, Words,
    WorstCases,
    evidence::{limit_is_tight, requirements::Requirement},
    first_few,
    outlook::SoonFull,
    workload_finding::number,
};
use culprit_model::{
    EngineId, Fix, Result, SectionProvenance, Severity, Unit,
    cause::CauseSubject,
    finding::{
        Actionability, CatalogObjectRef, Category, Confidence, DashboardSignalSlot, FindingFacts, QueryRef, Subject,
        SubjectKind,
    },
    format, key,
    outlook::{Goes, LimitReading},
    t,
};

use crate::{
    ClickhouseCheck,
    evidence::{ClickHouseObservation, ClickHousePartLimit, ClickHouseQueryResources},
    reads::source_id::CLICKHOUSE_PART_LIMITS,
};

static OWNERS: &[EngineId] = &[culprit_clickhouse_portable::ID];
/// Long enough to change how a job writes, or where its partitions begin.
const WARN_DAYS: u16 = 7;
/// If merges stand still, every table that somebody writes to gets there.
const MOST_LISTED: usize = 20;
const MOST_WRITERS: usize = 3;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        ClickhouseCheck::PartLimit,
        Category::Maintenance,
        crate::who::PARTS,
        &[Requirement::Additional(&[CLICKHOUSE_PART_LIMITS])],
        || CheckText {
            title: t!("provider.clickhouse.parts.check"),
            description: t!("provider.clickhouse.parts.about"),
        },
    );
    declaration.applicability = Applicability::Engines(OWNERS);
    declaration.dashboard_slot = Some(DashboardSignalSlot::ColumnarHealth);
    declaration
});

/// A statement of the query log, with what the log kept about its runs.
#[derive(Clone, Copy, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct LoggedStatement<'a> {
    pub id: &'a str,
    pub executions: f64,
    pub resources: &'a ClickHouseQueryResources,
}

impl LoggedStatement<'_> {
    /// The log lists the tables that a statement read beside the one it wrote to, so one table leaves no doubt.
    fn writes_to(&self, table: &str) -> bool {
        self.resources.examples.iter().any(|run| {
            let mut tables = run.tables.iter().filter(|table| !table.starts_with("_table_function."));
            // An unusual name is quoted there, and nowhere else.
            let is_this_one = tables.next().is_some_and(|only| only.replace('`', "") == table);
            run.written_rows > 0 && is_this_one && tables.next().is_none()
        })
    }
}

pub fn bind<'a>(
    origin: SectionProvenance,
    points: impl Iterator<Item = &'a ClickHouseObservation>,
    statements: impl Iterator<Item = LoggedStatement<'a>>,
) -> PartLimitDiagnosis<'a> {
    let partitions = points.filter_map(|point| match point {
        ClickHouseObservation::PartLimit(partition) => Some(partition),
        _ => None,
    });
    PartLimitDiagnosis {
        partitions: Contributed::new(origin.clone(), fullest(partitions)),
        statements: Contributed::new(origin, statements.collect()),
    }
}

pub struct PartLimitDiagnosis<'a> {
    /// The fullest one of each table.
    partitions: Contributed<Vec<&'a ClickHousePartLimit>>,
    statements: Contributed<Vec<LoggedStatement<'a>>>,
}

/// ClickHouse looks at the partition with the most parts only, and not even at that one if its parts are large.
fn fullest<'a>(partitions: impl Iterator<Item = &'a ClickHousePartLimit>) -> Vec<&'a ClickHousePartLimit> {
    let mut tables = BTreeMap::new();
    for partition in partitions {
        let most = tables.entry(subject_key(partition)).or_insert(partition);
        if partition.active_parts > most.active_parts {
            *most = partition;
        }
    }
    tables.into_values().filter(|partition| !is_exempt(partition)).collect()
}

fn is_exempt(partition: &ClickHousePartLimit) -> bool {
    partition.largest_average_bytes > 0
        && partition.bytes_on_disk / partition.active_parts > partition.largest_average_bytes
}

/// What happens to an insert into this table now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Insert {
    Fails,
    Waits,
    Works,
}

pub struct CrowdedTable {
    partition: ClickHousePartLimit,
    insert: Insert,
    share: f64,
    soon: Option<SoonFull>,
    is_written_by_somebody: bool,
}

impl Diagnosis for PartLimitDiagnosis<'_> {
    type Case<'s> = CrowdedTable;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn limits(&self, scan: &Scan<'_>) -> Result<Vec<LimitReading>> {
        Ok(scan.contribution(&self.partitions)?.iter().map(|partition| limit_of(partition)).collect())
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let statements = scan.contribution(&self.statements)?;
        let mut crowded: Vec<_> = scan
            .contribution(&self.partitions)?
            .iter()
            .filter_map(|partition| {
                let limit = limit_of(partition);
                let share = 100.0 * limit.used / limit.room;
                let (insert, soon) = (insert_into(partition), scan.soon_full(&limit));
                let is_case = insert != Insert::Works || limit_is_tight(share) || soon.is_some();
                is_case.then(|| {
                    let writers = writers_of(partition, statements);
                    let partition = ClickHousePartLimit::clone(partition);
                    decision(
                        CrowdedTable { partition, insert, share, soon, is_written_by_somebody: !writers.is_empty() },
                        writers,
                    )
                })
            })
            .collect();
        crowded.sort_by(|one, other| other.case.share.total_cmp(&one.case.share));
        Ok(crowded)
    }

    fn list(&self, _: &CrowdedTable) -> Option<WorstCases> {
        Some(WorstCases::first(MOST_LISTED))
    }

    fn verdict(&self, case: &CrowdedTable) -> Verdict {
        let severity = match case.insert {
            Insert::Fails => Severity::High,
            Insert::Waits => Severity::Medium,
            Insert::Works if limit_is_tight(case.share) => Severity::Medium,
            Insert::Works => case.soon.as_ref().map_or(Severity::Low, |soon| soon.severity),
        };
        Verdict {
            severity,
            confidence: Confidence::High,
            actionability: Actionability::NeedsAttention,
            category: Category::Maintenance,
        }
    }

    fn word(&self, _: &Wording<'_>, case: &CrowdedTable) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(PartLimitDiagnosis<'_>);

/// Two servers behind one address each have their own parts of a table.
fn subject_key(partition: &ClickHousePartLimit) -> String {
    format!("{}:{}", partition.node, partition.table)
}

fn limit_of(partition: &ClickHousePartLimit) -> LimitReading {
    LimitReading {
        limit: CauseSubject::Limit { limit: "parts".into(), of: Some(subject_key(partition)) },
        used: partition.active_parts as f64,
        room: partition.refuses_from as f64,
        // Each insert adds a part, and each merge takes some away.
        goes: Goes::UpAndDown,
        warn_days: WARN_DAYS,
    }
}

fn insert_into(partition: &ClickHousePartLimit) -> Insert {
    if partition.active_parts >= partition.refuses_from {
        Insert::Fails
    } else if partition.slows_from > 0 && partition.active_parts >= partition.slows_from {
        Insert::Waits
    } else {
        Insert::Works
    }
}

/// Each run writes at least one part, so the ones that ran most often come first.
fn writers_of(partition: &ClickHousePartLimit, statements: &[LoggedStatement<'_>]) -> Vec<QueryRef> {
    let table = format!("{}.{}", partition.database, partition.table);
    let mut writers: Vec<_> = statements.iter().filter(|statement| statement.writes_to(&table)).collect();
    writers.sort_by(|one, other| other.executions.total_cmp(&one.executions).then_with(|| one.id.cmp(other.id)));
    let named = writers.into_iter().map(|statement| QueryRef { id: statement.id.into(), plan_node: None, note: None });
    first_few(MOST_WRITERS, named)
}

fn decision(crowded: CrowdedTable, writers: Vec<QueryRef>) -> Decision<CrowdedTable> {
    let partition = &crowded.partition;
    let metrics = vec![
        number(key!("provider.clickhouse.parts.metric.active"), partition.active_parts as f64, Unit::Count),
        number(key!("provider.clickhouse.parts.metric.most"), partition.refuses_from as f64, Unit::Count),
    ];
    let table = CatalogObjectRef::Table { schema: partition.database.clone(), table: partition.table.clone() };
    Decision {
        subject_key: subject_key(partition),
        subject: Subject { kind: SubjectKind::Table, name: format!("{}.{}", partition.database, partition.table) },
        evidence: Evidence { metrics, queries: writers, ..Default::default() },
        facts: FindingFacts {
            outlook: crowded.soon.as_ref().map(|soon| soon.outlook.clone()),
            catalog_refs: vec![table],
            ..Default::default()
        },
        rate_basis: Default::default(),
        tense: Default::default(),
        case: crowded,
    }
}

fn words(crowded: &CrowdedTable) -> Words {
    let partition = &crowded.partition;
    let table = &partition.table;
    let title = match (crowded.insert, &crowded.soon) {
        (Insert::Fails, _) => t!("provider.clickhouse.parts.title.fails", table = table),
        (Insert::Waits, _) => t!("provider.clickhouse.parts.title.waits", table = table),
        (Insert::Works, Some(soon)) => t!("provider.clickhouse.parts.title.course", table = table, days = soon.days()),
        (Insert::Works, None) => t!("provider.clickhouse.parts.title.tight", table = table),
    };
    let measured = t!(
        "provider.clickhouse.parts.summary.measured",
        node = &partition.node,
        parts = partition.active_parts as usize,
        most = partition.refuses_from as usize
    );
    let waits = (partition.slows_from > 0)
        .then(|| t!("provider.clickhouse.parts.summary.waits", parts = partition.slows_from as usize));
    let who = if crowded.is_written_by_somebody {
        t!("provider.clickhouse.parts.summary.writers")
    } else {
        t!("provider.clickhouse.parts.summary.reason")
    };
    let course = crowded.soon.as_ref().map(SoonFull::sentence);
    Words {
        title,
        summary: [Some(measured), waits, Some(who), course].into_iter().flatten().collect::<Vec<_>>().join(" "),
        impact_label: t!("provider.clickhouse.parts.impact", share = format::percent_value(crowded.share)),
        metric_labels: vec![t!("provider.clickhouse.parts.metric.active"), t!("provider.clickhouse.parts.metric.most")],
        fix: Some(Fix { summary: t!("provider.clickhouse.parts.fix"), sql: None, cost: None }),
        verify: vec![t!("provider.clickhouse.parts.verify", table = table)],
        ..Default::default()
    }
}

#[cfg(test)]
mod tests;
