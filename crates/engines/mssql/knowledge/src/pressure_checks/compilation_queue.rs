//! Compiler admission pressure and suitably recent compiler-memory observations.

use std::{sync::LazyLock, time::Duration};

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, GradedSignal, Scan, Tense, Verdict, Wording,
    Words, evidence::Requirement, workload_finding::number,
};
use culprit_model::finding::{Category, Confidence, QueryRef, Subject, SubjectKind};
use culprit_model::resources::signal_id;
use culprit_model::{
    CheckId, EngineOwners, Fix, MeasurementScope, MetricKey, ObservationBounds, Result, Severity, SignalScope, Unit,
    format, key, t,
};

const RECENT_COMPILE_LOOKBACK: Duration = Duration::from_secs(5 * 60);
const CANDIDATE_MEMORY_KB: f64 = 16.0 * 1024.0;
const MAX_CANDIDATES: usize = 5;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration =
        CheckDecl::new(CheckId::parse("compile-queue").expect("declared check ID"), Category::Queries);
    declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
    declaration.requires = &[Requirement::Observed(|scan| {
        scan.base()
            .fields()
            .pressure
            .as_ref()
            .and_then(|pressure| {
                pressure.signal(&culprit_model::MetricKey::from_static(signal_id::COMPILATION_WAITING))
            })
            .is_some()
    })];
    declaration.graded_signal =
        Some(GradedSignal { key: MetricKey::parse(signal_id::COMPILATION_WAITING).expect("a valid signal key") });
    declaration
});

#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CompilationReading {
    pub query_id: String,
    pub first_compile_at: Option<String>,
    pub last_compile_at: String,
    pub compilations: String,
    pub seconds_since_first_compile: i64,
    pub last_kb: Option<f64>,
}

#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct Compilers {
    pub observed_until: String,
    pub readings: Vec<CompilationReading>,
}

pub struct CompilationQueueDiagnosis {
    evidence: Contributed<Option<Compilers>>,
}

impl CompilationQueueDiagnosis {
    pub fn bind(evidence: Contributed<Option<Compilers>>) -> Self {
        Self { evidence }
    }
}

pub struct CompilationQueue {
    waiting: f64,
    candidates: Vec<RecentCompiler>,
}

struct RecentCompiler {
    query_id: String,
    memory_bytes: f64,
    compiled_at: String,
}

impl Diagnosis for CompilationQueueDiagnosis {
    type Case<'s> = CompilationQueue;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let candidates = scan.contribution(&self.evidence)?;
        let Some(signal) = scan
            .base()
            .fields()
            .pressure
            .as_ref()
            .and_then(|p| p.signal(&culprit_model::MetricKey::from_static(signal_id::COMPILATION_WAITING)))
        else {
            return Ok(Vec::new());
        };
        if signal.scope != SignalScope::Now
            || signal.measurement_scope != Some(MeasurementScope::Database)
            || !signal.value.is_finite()
            || signal.value < 1.0
        {
            return Ok(Vec::new());
        }
        let case = CompilationQueue {
            waiting: signal.value,
            candidates: candidates.as_ref().map(recent_compilers).unwrap_or_default(),
        };
        Ok(vec![Decision {
            subject_key: "server".into(),
            subject: Subject { kind: SubjectKind::Database, name: scan.server().database.clone() },
            evidence: Evidence {
                metrics: vec![number(key!("check.compile_queue.metric.waiting"), case.waiting, Unit::Count)],
                queries: case
                    .candidates
                    .iter()
                    .map(|candidate| QueryRef { id: candidate.query_id.clone(), plan_node: None, note: None })
                    .collect(),
                ..Evidence::default()
            },
            facts: Default::default(),
            rate_basis: Default::default(),
            tense: Tense::Current,
            case,
        }])
    }

    fn verdict(&self, _: &CompilationQueue) -> Verdict {
        Verdict {
            category: Category::Queries,
            severity: Severity::Low,
            confidence: Confidence::High,
            actionability: Default::default(),
        }
    }

    fn word(&self, _: &Wording<'_>, case: &CompilationQueue) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(CompilationQueueDiagnosis);

fn recent_compilers(evidence: &Compilers) -> Vec<RecentCompiler> {
    let mut candidates: Vec<_> = evidence
        .readings
        .iter()
        .filter_map(|row| {
            if row.compilations.parse::<u64>().ok()? == 0
                || row.seconds_since_first_compile < 0
                || ObservationBounds::new(row.first_compile_at.as_deref()?, &row.last_compile_at).is_none()
            {
                return None;
            }
            let age = ObservationBounds::new(&row.last_compile_at, &evidence.observed_until)?;
            if !age.duration_at_most(RECENT_COMPILE_LOOKBACK) {
                return None;
            }
            let memory_kb = row.last_kb.filter(|kb| *kb >= CANDIDATE_MEMORY_KB)?;
            let memory_bytes = memory_kb * 1024.0;
            memory_bytes.is_finite().then(|| RecentCompiler {
                query_id: row.query_id.clone(),
                memory_bytes,
                compiled_at: row.last_compile_at.clone(),
            })
        })
        .collect();
    candidates.sort_by(|a, b| b.memory_bytes.total_cmp(&a.memory_bytes).then_with(|| a.query_id.cmp(&b.query_id)));
    candidates.truncate(MAX_CANDIDATES);
    candidates
}

fn words(case: &CompilationQueue) -> Words {
    let title = t!("check.compile_queue.title", n = case.waiting, count = format::count(case.waiting));
    Words {
        impact_label: title.clone(),
        title,
        summary: t!("check.compile_queue.summary"),
        metric_labels: vec![t!("check.compile_queue.metric.waiting")],
        query_notes: case
            .candidates
            .iter()
            .map(|candidate| {
                Some(t!(
                    "check.compile_queue.candidate",
                    memory = format::bytes(candidate.memory_bytes),
                    at = &candidate.compiled_at
                ))
            })
            .collect(),
        fix: Some(Fix { summary: t!("check.compile_queue.fix"), sql: None, cost: None }),
        verify: vec![t!("check.compile_queue.verify")],
        caveats: vec![t!("check.compile_queue.caveat")],
        ..Default::default()
    }
}
