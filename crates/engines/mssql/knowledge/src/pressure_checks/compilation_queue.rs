//! Compiler admission pressure and suitably recent compiler-memory observations.

use crate::query_store::compilation::report::BoundCompilationCase;
use std::{sync::LazyLock, time::Duration};

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, GradedSignal, Scan, Tense, Verdict, Wording,
    Words, evidence::Requirement, workload_finding::number,
};
use culprit_model::finding::{Category, Confidence, QueryRef, Subject, SubjectKind};
use culprit_model::resources::signal_id;
use culprit_model::{
    CheckId, EngineOwners, Fix, MetricKey, ObservationBounds, Result, SectionProvenance, Severity, Unit, format, key, t,
};

pub const ID: &str = "compile-queue";
const RECENT_COMPILE_LOOKBACK: Duration = Duration::from_secs(5 * 60);
const CANDIDATE_MEMORY_KB: f64 = 16.0 * 1024.0;
const MAX_CANDIDATES: usize = 5;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(CheckId::parse(ID).expect("declared check ID"), Category::Queries, || {
        culprit_check_kit::CheckText {
            title: culprit_model::t!("check.compile_queue.info.title"),
            description: culprit_model::t!("check.compile_queue.info.description"),
        }
    });
    declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
    declaration.requires = &[Requirement::Observed(|scan| {
        scan.base()
            .fields()
            .pressure
            .as_ref()
            .and_then(|pressure| {
                pressure
                    .signal(&MetricKey::from_static(signal_id::COMPILATION_WAITING))
                    .and_then(|s| s.current_database_queue())
            })
            .is_some()
    })];
    declaration.graded_signal =
        Some(GradedSignal { key: MetricKey::parse(signal_id::COMPILATION_WAITING).expect("a valid signal key") });
    declaration
});

pub struct CompilationQueueDiagnosis<'a>(Contributed<Vec<RecentCompiler<'a>>>);

impl<'a> CompilationQueueDiagnosis<'a> {
    pub(super) fn bind(origin: SectionProvenance, mut candidates: Vec<RecentCompiler<'a>>) -> Self {
        candidates.sort_by(|a, b| b.memory_bytes.total_cmp(&a.memory_bytes).then_with(|| a.query_id.cmp(b.query_id)));
        candidates.truncate(MAX_CANDIDATES);
        Self(Contributed::new(origin, candidates))
    }
}

pub struct CompilationQueue<'a> {
    waiting: f64,
    candidates: Vec<RecentCompiler<'a>>,
}

#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub(super) struct RecentCompiler<'a> {
    query_id: &'a str,
    memory_bytes: f64,
    compiled_at: &'a str,
}

impl<'a> RecentCompiler<'a> {
    pub(super) fn observed(case: &BoundCompilationCase<'a>, observed_until: &str, query_id: &'a str) -> Option<Self> {
        let row = case.native;
        if case.count == 0
            || row.seconds_since_first_compile < 0
            || ObservationBounds::new(&case.first_compile_at, &row.last_compile_at).is_none()
        {
            return None;
        }
        let age = ObservationBounds::new(&row.last_compile_at, observed_until)?;
        if !age.duration_at_most(RECENT_COMPILE_LOOKBACK) {
            return None;
        }
        let memory_kb = row.memory?.last_kb.filter(|kb| *kb >= CANDIDATE_MEMORY_KB)?;
        let memory_bytes = memory_kb * 1024.0;
        memory_bytes.is_finite().then_some(Self { query_id, memory_bytes, compiled_at: &row.last_compile_at })
    }
}

impl<'a> Diagnosis for CompilationQueueDiagnosis<'a> {
    type Case<'s> = CompilationQueue<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let candidates = scan.contribution(&self.0)?;
        let Some(waiting) = scan
            .base()
            .fields()
            .pressure
            .as_ref()
            .and_then(|p| p.signal(&MetricKey::from_static(signal_id::COMPILATION_WAITING)))
            .and_then(|signal| signal.current_database_queue())
            .filter(|count| *count > 0.0)
        else {
            return Ok(Vec::new());
        };
        let case = CompilationQueue { waiting, candidates: candidates.clone() };
        Ok(vec![Decision {
            subject_key: "server".into(),
            subject: Subject { kind: SubjectKind::Database, name: scan.server().database.clone() },
            evidence: Evidence {
                metrics: vec![number(key!("check.compile_queue.metric.waiting"), case.waiting, Unit::Count)],
                queries: case
                    .candidates
                    .iter()
                    .map(|candidate| QueryRef { id: candidate.query_id.to_owned(), plan_node: None, note: None })
                    .collect(),
                ..Evidence::default()
            },
            facts: Default::default(),
            rate_basis: Default::default(),
            tense: Tense::Current,
            case,
        }])
    }

    fn verdict(&self, _: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: Category::Queries,
            severity: Severity::Low,
            confidence: Confidence::High,
            actionability: Default::default(),
        }
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(CompilationQueueDiagnosis<'_>);

fn words(case: &CompilationQueue<'_>) -> Words {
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
                    at = candidate.compiled_at
                ))
            })
            .collect(),
        fix: Some(Fix { summary: t!("check.compile_queue.fix"), sql: None, cost: None }),
        verify: vec![t!("check.compile_queue.verify")],
        caveats: vec![t!("check.compile_queue.caveat")],
        ..Default::default()
    }
}
