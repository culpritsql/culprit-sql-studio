//! Decide storage capacity from exact native measurements or independently supported chart data.

use crate::MssqlCheck;
use std::sync::LazyLock;

use super::allocation::{Allocation, AllocationReading, CAPACITY_SOURCES};
use culprit_check_kit::outlook::SoonFull;
use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, MetricEvidence, MetricValue, Scan, Tense,
    Verdict, Wording, Words,
    evidence::requirements::{Observation, Requirement},
    workload_finding::number,
};
use culprit_model::cause::CauseSubject;
use culprit_model::file_kind::FileKind;
use culprit_model::finding::{
    Actionability, Category, Confidence, DashboardSignalSlot, FindingFacts, Subject, SubjectKind,
};
use culprit_model::outlook::{Goes, LimitReading};
use culprit_model::resources::FileScope;
use culprit_model::{Fix, Result, Severity, Unit, format, key, t};
use culprit_model::{i18n::MessageValue, message};

pub const CAPACITY_WARNING_PERCENT: u32 = 90;
pub const CAPACITY_ATTENTION_PERCENT: u32 = 95;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        MssqlCheck::StorageCapacity,
        Category::Configuration,
        culprit_protocol::derived_diagnosis::responsibility::Responsibility::ItsSubject,
        &[Requirement::Observed(Observation::Spaces, &CAPACITY_SOURCES)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.storage_capacity.info.title"),
            description: culprit_model::t!("check.storage_capacity.info.description"),
        },
    );
    declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
    declaration.dashboard_slot = Some(DashboardSignalSlot::OperationalHealth);
    declaration
});

pub struct StorageCapacityDiagnosis {
    readings: Contributed<Vec<AllocationReading>>,
}

impl StorageCapacityDiagnosis {
    pub fn bind(readings: Contributed<Vec<AllocationReading>>) -> Self {
        Self { readings }
    }
}

impl Diagnosis for StorageCapacityDiagnosis {
    type Case<'s> = FullSpace;
    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn limits(&self, scan: &Scan<'_>) -> Result<Vec<LimitReading>> {
        Ok(scan.contribution(&self.readings)?.iter().filter_map(limit_of).collect())
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let has_disks = !scan.server().platform().is_some_and(|platform| platform.is_azure_sql_database());
        Ok(scan
            .contribution(&self.readings)?
            .iter()
            .filter_map(|reading| {
                let soon = limit_of(reading).and_then(|limit| scan.soon_full(&limit));
                let warning = if soon.is_some() { 0 } else { CAPACITY_WARNING_PERCENT };
                let occupied = reading.reading.qualify(warning, CAPACITY_ATTENTION_PERCENT)?;
                let shared = reading.scope == FileScope::Server;
                let reuse = reading.reuse_wait.as_ref().filter(|reason| reason.as_str() != "NOTHING").cloned();
                // A nearly occupied log with autogrowth room is ordinary operation.
                let actionable = !shared
                    && occupied.constrained
                    && occupied.attention
                    && (reading.kind != FileKind::Log || reuse.is_some());
                Some(decision(FullSpace {
                    reading: reading.clone(),
                    used: occupied.used,
                    capacity: occupied.capacity,
                    free: occupied.free,
                    share: occupied.share,
                    allocation: occupied.allocation,
                    shared,
                    reuse,
                    actionable,
                    on_an_unknown_disk: has_disks
                        && soon.is_some()
                        && matches!(occupied.allocation, Allocation::Configured),
                    soon,
                }))
            })
            .collect())
    }

    fn verdict(&self, case: &FullSpace) -> Verdict {
        verdict(case)
    }
    fn word(&self, _: &Wording<'_>, case: &FullSpace) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(StorageCapacityDiagnosis);

/// Long enough to order storage, or to agree which old rows can go.
const WARN_DAYS: u16 = 30;

fn limit_of(reading: &AllocationReading) -> Option<LimitReading> {
    let (used, room) = reading.reading.of_room()?;
    Some(LimitReading {
        limit: CauseSubject::Limit { limit: "storage".into(), of: Some(reading.subject_key.clone()) },
        used,
        room,
        goes: match reading.kind {
            FileKind::Data | FileKind::Other => Goes::Up,
            FileKind::Log | FileKind::Temp => Goes::UpAndDown,
        },
        warn_days: WARN_DAYS,
    })
}

pub struct FullSpace {
    reading: AllocationReading,
    used: f64,
    capacity: f64,
    free: f64,
    share: f64,
    allocation: Allocation,
    shared: bool,
    reuse: Option<String>,
    actionable: bool,
    soon: Option<SoonFull>,
    /// The file still has to grow for that. Nothing that a scan reads says how much of its disk is free.
    on_an_unknown_disk: bool,
}

fn verdict(full: &FullSpace) -> Verdict {
    Verdict {
        actionability: if full.actionable || full.soon.is_some() {
            Actionability::NeedsAttention
        } else {
            Actionability::Information
        },
        category: Category::Configuration,
        severity: full.soon.as_ref().map_or(Severity::Low, |soon| soon.severity).max(if full.actionable {
            Severity::Medium
        } else {
            Severity::Low
        }),
        confidence: Confidence::High,
    }
}

fn metrics(full: &FullSpace) -> Vec<culprit_check_kit::MetricEvidence> {
    vec![
        number(key!("check.storage_capacity.metric.used"), full.used, Unit::Bytes),
        number(key!("check.storage_capacity.metric.allocation"), full.capacity, Unit::Bytes),
        number(key!("check.storage_capacity.metric.free"), full.free, Unit::Bytes),
    ]
}

fn decision(full: FullSpace) -> Decision<FullSpace> {
    let mut measurements = metrics(&full);
    measurements.extend(full.reading.parts.iter().filter(|(_, bytes)| bytes.is_finite() && *bytes >= 0.0).map(
        |(_, bytes)| MetricEvidence { key: None, value: MetricValue::Number { value: *bytes, unit: Unit::Bytes } },
    ));
    Decision {
        subject_key: full.reading.subject_key.clone(),
        subject: Subject { kind: SubjectKind::Database, name: full.reading.name.clone() },
        evidence: Evidence { metrics: measurements, ..Default::default() },
        facts: FindingFacts { outlook: full.soon.as_ref().map(|soon| soon.outlook.clone()), ..full.reading.facts() },
        rate_basis: Default::default(),
        tense: Tense::Current,
        case: full,
    }
}

fn words(full: &FullSpace) -> Words {
    let space = &full.reading;
    let mut f = Words {
        metric_labels: vec![
            t!("check.storage_capacity.metric.used"),
            t!("check.storage_capacity.metric.allocation"),
            t!("check.storage_capacity.metric.free"),
        ],
        ..Words::default()
    };
    f.metric_labels.extend(
        space.parts.iter().filter(|(_, bytes)| bytes.is_finite() && *bytes >= 0.0).map(|(name, _)| name.clone()),
    );
    let name = &space.name;
    let used = MessageValue::Bytes(full.used);
    let capacity = MessageValue::Bytes(full.capacity);
    let title = match full.allocation {
        Allocation::Available => {
            message!("check.storage_capacity.title.available", name = name, used = used, capacity = capacity)
        }
        Allocation::Configured => {
            message!("check.storage_capacity.title.configured", name = name, used = used, capacity = capacity)
        }
        Allocation::Allocated => {
            message!("check.storage_capacity.title.allocated", name = name, used = used, capacity = capacity)
        }
    };
    f.title = match &full.soon {
        Some(soon) => t!("check.storage_capacity.title.course", name = name, days = soon.days()),
        None => title.render(),
    };
    let free = full.free;
    let mut summary = vec![t!("check.storage_capacity.summary.measured", free = format::bytes(free))];
    if full.shared {
        summary.push(t!("check.storage_capacity.summary.shared"));
    }
    summary.push(match full.allocation {
        Allocation::Available => t!("check.storage_capacity.summary.constrained"),
        Allocation::Configured | Allocation::Allocated => t!("check.storage_capacity.summary.can_grow"),
    });
    if let Some(reason) = &full.reuse {
        let reason = super::log_reuse::reuse_wait(reason);
        summary.push(message!("check.storage_capacity.summary.reuse", reason = reason).render());
    }
    summary.push(match &full.soon {
        Some(soon) => soon.sentence(),
        None => t!("check.storage_capacity.summary.not_measured"),
    });
    if full.on_an_unknown_disk {
        summary.push(t!("check.storage_capacity.summary.disk_unknown"));
    }
    f.summary = summary.join(" ");
    f.impact_label = t!("check.storage_capacity.impact", share = format::percent(full.share));
    f.fix = Some(Fix {
        summary: if space.kind == FileKind::Log {
            t!("check.storage_capacity.fix.log")
        } else if full.shared {
            t!("check.storage_capacity.fix.shared")
        } else {
            t!("check.storage_capacity.fix.data")
        },
        sql: None,
        cost: None,
    });
    f.verify = vec![t!("check.storage_capacity.verify")];
    f
}
