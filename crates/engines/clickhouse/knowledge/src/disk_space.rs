//! Say when a local disk of a ClickHouse server is nearly full, and weeks before if its days show where it's going.

use std::{cmp::Reverse, sync::LazyLock};

use culprit_check_kit::{
    Applicability, CheckDecl, CheckText, Contributed, Decision, Diagnosis, Evidence, MetricEvidence, Scan, Verdict,
    Wording, Words,
    evidence::{limit_is_reached, limit_is_tight, requirements::Requirement},
    first_few,
    outlook::SoonFull,
    workload_finding::number,
};
use culprit_model::{
    EngineId, Fix, Result, SectionProvenance, Severity, Unit,
    cause::CauseSubject,
    finding::{Actionability, Category, Confidence, DashboardSignalSlot, FindingFacts, QueryRef, Subject, SubjectKind},
    format, key,
    outlook::{Goes, LimitReading},
    t,
};

use crate::{
    ClickhouseCheck,
    evidence::{ClickHouseDiskSpace, ClickHouseObservation},
    part_limit::LoggedStatement,
    reads::source_id::CLICKHOUSE_DISK_SPACE,
};

static OWNERS: &[EngineId] = &[culprit_clickhouse_portable::ID];
/// Long enough to order storage, or to agree which old data can go.
const WARN_DAYS: u16 = 30;
const MOST_WRITERS: usize = 3;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        ClickhouseCheck::DiskSpace,
        Category::Maintenance,
        crate::who::DISK,
        &[Requirement::Additional(&[CLICKHOUSE_DISK_SPACE])],
        || CheckText { title: t!("provider.clickhouse.disk.check"), description: t!("provider.clickhouse.disk.about") },
    );
    declaration.applicability = Applicability::Engines(OWNERS);
    declaration.dashboard_slot = Some(DashboardSignalSlot::ColumnarHealth);
    declaration
});

pub fn bind<'a>(
    origin: SectionProvenance,
    points: impl Iterator<Item = &'a ClickHouseObservation>,
    statements: impl Iterator<Item = LoggedStatement<'a>>,
) -> DiskSpaceDiagnosis<'a> {
    let disks = points.filter_map(|point| match point {
        ClickHouseObservation::DiskSpace(disk) => Some(disk),
        _ => None,
    });
    DiskSpaceDiagnosis {
        disks: Contributed::new(origin.clone(), disks.collect()),
        statements: Contributed::new(origin, statements.collect()),
    }
}

/// The disk that this row measures, as its finding names it.
pub(crate) fn measured_disk(point: &ClickHouseObservation) -> Option<String> {
    if let ClickHouseObservation::DiskSpace(disk) = point { Some(subject_key(disk)) } else { None }
}

pub struct DiskSpaceDiagnosis<'a> {
    disks: Contributed<Vec<&'a ClickHouseDiskSpace>>,
    statements: Contributed<Vec<LoggedStatement<'a>>>,
}

pub struct FullDisk {
    disk: ClickHouseDiskSpace,
    used: f64,
    share: f64,
    soon: Option<SoonFull>,
    somebody_wrote: bool,
}

impl Diagnosis for DiskSpaceDiagnosis<'_> {
    type Case<'s> = FullDisk;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn limits(&self, scan: &Scan<'_>) -> Result<Vec<LimitReading>> {
        Ok(scan.contribution(&self.disks)?.iter().map(|disk| limit_of(disk)).collect())
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let writers = who_wrote_the_most(scan.contribution(&self.statements)?);
        let full = scan.contribution(&self.disks)?.iter().filter_map(|disk| {
            let limit = limit_of(disk);
            let share = 100.0 * limit.used / limit.room;
            let soon = scan.soon_full(&limit);
            (limit_is_tight(share) || soon.is_some()).then(|| {
                let (disk, somebody_wrote) = (ClickHouseDiskSpace::clone(disk), !writers.is_empty());
                decision(FullDisk { disk, used: limit.used, share, soon, somebody_wrote }, writers.clone())
            })
        });
        Ok(full.collect())
    }

    fn verdict(&self, case: &FullDisk) -> Verdict {
        let reached = limit_is_reached(case.share);
        let severity = if reached { Severity::Medium } else { Severity::Low };
        Verdict {
            severity: severity.max(case.soon.as_ref().map_or(Severity::Low, |soon| soon.severity)),
            confidence: Confidence::High,
            actionability: if reached || case.soon.is_some() {
                Actionability::NeedsAttention
            } else {
                Actionability::Information
            },
            category: Category::Maintenance,
        }
    }

    fn word(&self, _: &Wording<'_>, case: &FullDisk) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(DiskSpaceDiagnosis<'_>);

/// Two servers behind one address each have a disk of the same name.
fn subject_key(disk: &ClickHouseDiskSpace) -> String {
    format!("{}:{}", disk.node, disk.disk)
}

fn limit_of(disk: &ClickHouseDiskSpace) -> LimitReading {
    LimitReading {
        limit: CauseSubject::Limit { limit: "disk".into(), of: Some(subject_key(disk)) },
        used: (disk.total_bytes - disk.available_bytes) as f64,
        room: disk.total_bytes as f64,
        // A merge writes its new part before it removes the old ones, so the use goes up and down all day.
        goes: Goes::UpAndDown,
        warn_days: WARN_DAYS,
    }
}

fn who_wrote_the_most(statements: &[LoggedStatement<'_>]) -> Vec<QueryRef> {
    let wrote = |statement: &LoggedStatement<'_>| statement.resources.bytes_written.filter(|bytes| *bytes > 0);
    let mut writers: Vec<_> =
        statements.iter().filter_map(|statement| Some((wrote(statement)?, statement.id))).collect();
    writers.sort_by_key(|(bytes, id)| (Reverse(*bytes), *id));
    let named = writers.into_iter().map(|(_, id)| QueryRef { id: id.into(), plan_node: None, note: None });
    first_few(MOST_WRITERS, named)
}

fn metrics(full: &FullDisk) -> Vec<MetricEvidence> {
    vec![
        number(key!("provider.clickhouse.disk.metric.used"), full.used, Unit::Bytes),
        number(key!("provider.clickhouse.disk.metric.size"), full.disk.total_bytes as f64, Unit::Bytes),
        number(key!("provider.clickhouse.disk.metric.free"), full.disk.available_bytes as f64, Unit::Bytes),
    ]
}

fn decision(full: FullDisk, writers: Vec<QueryRef>) -> Decision<FullDisk> {
    Decision {
        subject_key: subject_key(&full.disk),
        subject: Subject { kind: SubjectKind::Database, name: full.disk.disk.clone() },
        evidence: Evidence { metrics: metrics(&full), queries: writers, ..Default::default() },
        facts: FindingFacts { outlook: full.soon.as_ref().map(|soon| soon.outlook.clone()), ..Default::default() },
        rate_basis: Default::default(),
        tense: Default::default(),
        case: full,
    }
}

fn words(full: &FullDisk) -> Words {
    let disk = &full.disk;
    let share = format::percent_value(full.share);
    let mut summary = vec![
        t!(
            "provider.clickhouse.disk.summary.measured",
            node = &disk.node,
            free = format::bytes(disk.available_bytes as f64),
            size = format::bytes(disk.total_bytes as f64)
        ),
        t!("provider.clickhouse.disk.summary.merges"),
    ];
    summary.extend(full.somebody_wrote.then(|| t!("provider.clickhouse.disk.summary.writers")));
    summary.extend(full.soon.as_ref().map(SoonFull::sentence));
    Words {
        title: match &full.soon {
            Some(soon) => t!("provider.clickhouse.disk.title.course", disk = &disk.disk, days = soon.days()),
            None => t!("provider.clickhouse.disk.title.share", disk = &disk.disk, share = &share),
        },
        summary: summary.join(" "),
        impact_label: t!("provider.clickhouse.disk.impact", share = &share),
        metric_labels: vec![
            t!("provider.clickhouse.disk.metric.used"),
            t!("provider.clickhouse.disk.metric.size"),
            t!("provider.clickhouse.disk.metric.free"),
        ],
        fix: Some(Fix { summary: t!("provider.clickhouse.disk.fix"), sql: None, cost: None }),
        verify: vec![t!("provider.clickhouse.disk.verify", disk = &disk.disk)],
        ..Default::default()
    }
}

#[cfg(test)]
mod tests;
