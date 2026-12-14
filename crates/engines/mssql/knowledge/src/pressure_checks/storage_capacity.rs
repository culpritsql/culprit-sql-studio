//! Decide storage capacity from exact native measurements or independently supported chart data.

use std::sync::LazyLock;

use super::allocation::{Allocation, AllocationReading, CAPACITY_SOURCES};
use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, MetricEvidence, MetricValue, Scan, Tense,
    Verdict, Wording, Words, evidence::Requirement, workload_finding::number,
};
use culprit_model::file_kind::FileKind;
use culprit_model::finding::{Actionability, Category, Confidence, DashboardSignalSlot, Subject, SubjectKind};
use culprit_model::resources::FileScope;
use culprit_model::{CheckId, Fix, Result, Severity, SourceState, Unit, format, key, t};
use culprit_model::{i18n::MessageValue, message};

pub const CAPACITY_WARNING_PERCENT: u32 = 90;
pub const CAPACITY_ATTENTION_PERCENT: u32 = 95;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration =
        CheckDecl::new(CheckId::parse("storage-capacity").expect("declared check ID"), Category::Configuration, || {
            culprit_check_kit::CheckText {
                title: culprit_model::t!("check.storage_capacity.info.title"),
                description: culprit_model::t!("check.storage_capacity.info.description"),
            }
        });
    declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
    declaration.requires = &[Requirement::Observed(|scan| {
        let sources = &scan.base().fields().sources;
        CAPACITY_SOURCES.iter().all(|name| {
            culprit_model::coverage::source_outcome(sources, name)
                .is_some_and(|source| matches!(source.state, SourceState::Collected | SourceState::Empty))
        })
    })];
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

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        Ok(scan
            .contribution(&self.readings)?
            .iter()
            .filter_map(|reading| {
                let occupied = reading.reading.qualify(CAPACITY_WARNING_PERCENT, CAPACITY_ATTENTION_PERCENT)?;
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
}

fn verdict(full: &FullSpace) -> Verdict {
    Verdict {
        actionability: if full.actionable { Actionability::NeedsAttention } else { Actionability::Information },
        category: Category::Configuration,
        severity: if full.actionable { Severity::Medium } else { Severity::Low },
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
        facts: full.reading.facts(),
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
    f.title = title.render();
    f.messages.title = Some(title);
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
        summary.push(t!("check.storage_capacity.summary.reuse", reason = reason));
    }
    // Two spaces before the last sentence, as this summary has always read.
    f.summary = format!("{} {}", summary.join(" "), t!("check.storage_capacity.summary.not_measured"));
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
