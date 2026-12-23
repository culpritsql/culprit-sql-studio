use culprit_model::{
    Capability, CheckId, Engine, EngineId, EngineRefusal, FindingId, Fix, Metric, MetricKey, Result, Severity, Unit,
    UtcInstant,
    finding::{
        Actionability, Category, CheckInfo, Confidence, DashboardSignalSlot, ElapsedTimeExplanation, Finding,
        FindingFacts, FindingRole, Impact, IndexAdviceRole, QueryRef, Subject, VerificationBasis,
    },
    i18n::MessageValue,
};

use crate::{
    Scan, Wording,
    engine_policy::AnalysisPolicies,
    evidence::{
        RateBasis,
        requirements::{self, Requirement},
    },
};

#[derive(Clone, Copy)]
pub enum Applicability {
    All,
    Engines(&'static [EngineId]),
    Where(fn(Engine) -> bool),
    /// The engines whose policy lists this check run it.
    OptIn(OptInCheck),
}

/// The shared checks that rely on evidence not every engine has. Each engine's Knowledge package lists the ones it
/// runs in its [analysis policy](crate::engine_policy::EngineAnalysisPolicy), and says nothing about the others.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OptInCheck {
    AuditDisabled,
    BackupRetentionShort,
    BigResult,
    ChattyQuery,
    Config,
    ConnectionChurn,
    Deadlocks,
    DuplicateIndex,
    FailingQuery,
    FilteredScan,
    HeldCleanup,
    IntegrityCheckOverdue,
    LargeRows,
    LogVolume,
    OperationalErrors,
    OverIndexed,
    OverlappingIndex,
    PasswordAuthEnabled,
    PlanInsights,
    PlanWarnings,
    PlanningTime,
    PublicEndpoint,
    Regression,
    RepeatedRequest,
    ReplicaLag,
    ScanHeavy,
    SequenceCapacity,
    StaleStatistics,
    UnencryptedConnections,
    UnindexedForeignKey,
    UnusedIndex,
    WorkerPressure,
}

impl OptInCheck {
    /// Every one, for the test engine: it has all the evidence a test gives it.
    #[cfg(any(test, feature = "test-support"))]
    pub const ALL: &'static [Self] = &[
        Self::AuditDisabled,
        Self::BackupRetentionShort,
        Self::BigResult,
        Self::ChattyQuery,
        Self::Config,
        Self::ConnectionChurn,
        Self::Deadlocks,
        Self::DuplicateIndex,
        Self::FailingQuery,
        Self::FilteredScan,
        Self::HeldCleanup,
        Self::IntegrityCheckOverdue,
        Self::LargeRows,
        Self::LogVolume,
        Self::OperationalErrors,
        Self::OverIndexed,
        Self::OverlappingIndex,
        Self::PasswordAuthEnabled,
        Self::PlanInsights,
        Self::PlanWarnings,
        Self::PlanningTime,
        Self::PublicEndpoint,
        Self::Regression,
        Self::RepeatedRequest,
        Self::ReplicaLag,
        Self::ScanHeavy,
        Self::SequenceCapacity,
        Self::StaleStatistics,
        Self::UnencryptedConnections,
        Self::UnindexedForeignKey,
        Self::UnusedIndex,
        Self::WorkerPressure,
    ];
}

/// Grading rule for a check-owned pressure signal tile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SignalGradeKind {
    /// A queue count: zero means empty (`health.queue_empty`).
    #[default]
    Queue,
    /// A cleanup holder age/distance: zero is still graded normally and falls back to `health.cleanup_holder`.
    CleanupHolder,
}

#[derive(Clone)]
pub struct GradedSignal {
    pub key: MetricKey,
}

/// Catalog wording is resolved in the language of the current analysis or listing.
pub struct CheckText {
    pub title: String,
    pub description: String,
}

/// Static semantics for registration, evidence assessment, refinement, and views.
#[derive(Clone)]
pub struct CheckDecl {
    pub id: CheckId,
    pub category: Category,
    pub text: fn() -> CheckText,
    pub applicability: Applicability,
    pub capabilities: &'static [Capability],
    pub requires: &'static [Requirement<'static>],
    pub refine_role: Option<FindingRole>,
    pub dashboard_slot: Option<DashboardSignalSlot>,
    pub explains_elapsed_time: Option<ElapsedTimeExplanation>,
    pub index_advice: Option<IndexAdviceRole>,
    pub graded_signal: Option<GradedSignal>,
    pub signal_grade_kind: SignalGradeKind,
}

impl CheckDecl {
    pub fn new(
        id: CheckId,
        category: Category,
        requires: &'static [Requirement<'static>],
        text: fn() -> CheckText,
    ) -> Self {
        Self {
            id,
            category,
            text,
            applicability: Applicability::All,
            capabilities: &[],
            requires,
            refine_role: None,
            dashboard_slot: None,
            explains_elapsed_time: None,
            index_advice: None,
            graded_signal: None,
            signal_grade_kind: SignalGradeKind::Queue,
        }
    }

    pub fn apply_facts(&self, facts: &mut FindingFacts) {
        facts.refine_role = self.refine_role.or(facts.refine_role);
        facts.signal_slot = self.dashboard_slot.or(facts.signal_slot);
        facts.explains_elapsed_time = self.explains_elapsed_time.or(facts.explains_elapsed_time);
        facts.index_advice = self.index_advice.or(facts.index_advice);
    }

    /// Whether the check runs on an engine that opted in to these checks.
    pub fn applies(&self, engine: Engine, opted_in: &[OptInCheck]) -> bool {
        match self.applicability {
            Applicability::All => true,
            Applicability::Engines(ids) => ids.contains(&engine.id()),
            Applicability::Where(applies) => applies(engine),
            Applicability::OptIn(check) => opted_in.contains(&check),
        }
    }

    pub fn info(&self, engines: impl IntoIterator<Item = Engine>, policies: &AnalysisPolicies) -> CheckInfo {
        let CheckText { title, description } = (self.text)();
        CheckInfo {
            id: self.id.clone(),
            title,
            category: self.category,
            engines: engines
                .into_iter()
                .filter(|engine| self.applies(*engine, policies.opt_in_checks(*engine)))
                .map(|engine| engine.id())
                .collect(),
            requires: self.capabilities.to_vec(),
            description,
        }
    }

    /// Positive findings may be decided from partial evidence. This gate is for an assessed negative.
    pub fn can_assess_absence(&self, scan: &Scan<'_>) -> bool {
        scan.runs(self)
            && self.capabilities.iter().all(|capability| scan.server().has(*capability))
            && matches!(
                requirements::assess_in(
                    self.requires,
                    scan.base(),
                    culprit_model::engine_access::EngineAccess::admitted(scan.engine())
                ),
                culprit_model::check_evidence::CheckEvidence::Available
                    | culprit_model::check_evidence::CheckEvidence::Queries { reason: None, .. }
            )
    }
}

pub trait Check: Send + Sync {
    fn declaration(&self) -> &CheckDecl;
    fn run(&self, scan: &Scan<'_>) -> Result<Vec<Finding>>;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tense {
    #[default]
    Current,
    Historical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub severity: Severity,
    pub confidence: Confidence,
    pub actionability: Actionability,
    pub category: Category,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum ScoreBasis {
    #[default]
    Severity,
    DatabaseTimeShare(f64),
    /// A check-specific numeric ranking rule selected with the evidence.
    Explicit(f64),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ImpactEvidence {
    pub score: ScoreBasis,
    pub db_time_share: Option<f64>,
    pub time_ms_per_day: Option<f64>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum MetricValue {
    Number {
        value: f64,
        unit: Unit,
    },
    /// Anything the check wrote. A shared copy withholds it, unless it was worded through the catalog.
    Text(String),
    /// The name of an object, or a list of them. A shared copy shows it when the scan holds that name.
    Name(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct MetricEvidence {
    pub key: Option<MetricKey>,
    pub value: MetricValue,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Evidence {
    pub impact: ImpactEvidence,
    pub metrics: Vec<MetricEvidence>,
    pub queries: Vec<QueryRef>,
    pub verification_basis: VerificationBasis,
    pub last_seen: Option<UtcInstant>,
    pub inactive: bool,
}

pub struct Decision<Case> {
    pub case: Case,
    pub subject_key: String,
    pub subject: Subject,
    pub evidence: Evidence,
    pub facts: FindingFacts,
    pub rate_basis: RateBasis,
    pub tense: Tense,
}

impl<C> Decision<C> {
    pub fn map_case<T>(self, map: impl FnOnce(C) -> T) -> Decision<T> {
        Decision {
            case: map(self.case),
            subject_key: self.subject_key,
            subject: self.subject,
            facts: self.facts,
            evidence: self.evidence,
            rate_basis: self.rate_basis,
            tense: self.tense,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Words {
    /// Optional display wording for a subject whose identity is supplied separately by the decision.
    pub subject_name: Option<String>,
    pub title: String,
    pub summary: String,
    /// Wording for the same plan change when another finding carries it.
    pub plan_timeline: Option<culprit_model::finding::PlanTimelineWording>,
    pub fix: Option<Fix>,
    pub verify: Vec<String>,
    pub caveats: Vec<String>,
    pub impact_label: String,
    pub impact_label_key: String,
    /// In decision order, one wording for every metric. The case retains the numbers and stable keys.
    pub metric_labels: Vec<String>,
    /// Optional text overrides in the same order as the metric evidence.
    pub metric_texts: Vec<Option<String>>,
    /// Optional notes in the same order as the query references.
    pub query_notes: Vec<Option<String>>,
    /// The recipes a check records itself, such as an engine's error text. The kit records the others.
    pub messages: culprit_model::finding::FindingMessages,
}

impl Words {
    /// Apply presentation overrides after verifying they align with the decision's rows.
    pub fn apply_evidence(&mut self, evidence: &mut Evidence) -> Result<()> {
        let metrics = evidence.metrics.len();
        let queries = evidence.queries.len();
        if self.metric_labels.len() != metrics
            || (!self.metric_texts.is_empty() && self.metric_texts.len() != metrics)
            || (!self.query_notes.is_empty() && self.query_notes.len() != queries)
        {
            return Err(EngineRefusal::InvalidSource.into());
        }
        for (metric, text) in evidence.metrics.iter_mut().zip(self.metric_texts.drain(..)) {
            if let Some(text) = text {
                metric.value = MetricValue::Text(text);
            }
        }
        for (query, note) in evidence.queries.iter_mut().zip(self.query_notes.drain(..)) {
            query.note = note;
        }
        Ok(())
    }
}

pub trait Diagnosis: Send + Sync {
    type Case<'s>;
    fn declaration(&self) -> &CheckDecl;
    /// A delegated diagnosis can publish another finding family without changing its registered check.
    fn finding_family<'a>(&'a self, _: &Self::Case<'_>) -> &'a CheckId {
        &self.declaration().id
    }
    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>>;
    fn verdict(&self, case: &Self::Case<'_>) -> Verdict;
    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words;
}

pub fn run_diagnosis<D: Diagnosis>(diagnosis: &D, scan: &Scan<'_>) -> Result<Vec<Finding>> {
    Ok(run_diagnosis_with(diagnosis, scan, |_| ())?.into_iter().map(|(finding, ())| finding).collect())
}

/// Carry a native custody reference from the same case used to construct the finding.
pub fn run_diagnosis_with<D: Diagnosis, Receipt>(
    diagnosis: &D,
    scan: &Scan<'_>,
    receipt: impl Fn(&D::Case<'_>) -> Receipt,
) -> Result<Vec<(Finding, Receipt)>> {
    let declaration = diagnosis.declaration();
    if !scan.runs(declaration) {
        return Ok(Vec::new());
    }
    diagnosis
        .decide(scan)?
        .into_iter()
        .map(|decision| {
            let anchor = receipt(&decision.case);
            Ok((word_decision(diagnosis, scan, decision)?, anchor))
        })
        .collect()
}

/// Render one decision from an admitted scan with the same checks as a complete diagnosis run.
pub fn word_decision<'s, D: Diagnosis>(
    diagnosis: &D,
    scan: &Scan<'s>,
    decision: Decision<D::Case<'s>>,
) -> Result<Finding> {
    let id = FindingId::new(diagnosis.finding_family(&decision.case), &decision.subject_key)?;
    let verdict = diagnosis.verdict(&decision.case);
    let word = || {
        let wording = Wording::for_decision(scan, decision.rate_basis, decision.tense);
        let words = diagnosis.word(&wording, &decision.case);
        build_finding(diagnosis.declaration(), id.clone(), &decision, verdict, words)
    };
    let mut finding = word()?;
    let (recorded, recording) = culprit_model::i18n::record(word);
    crate::recipes::keep_recipes(&mut finding, &recorded?, &recording);
    Ok(finding)
}

fn build_finding<Case>(
    declaration: &CheckDecl,
    id: FindingId,
    decision: &Decision<Case>,
    verdict: Verdict,
    mut words: Words,
) -> Result<Finding> {
    let mut evidence = decision.evidence.clone();
    words.apply_evidence(&mut evidence)?;
    let mut subject = decision.subject.clone();
    if let Some(name) = words.subject_name {
        subject.name = name;
    }
    let mut facts = decision.facts.clone();
    declaration.apply_facts(&mut facts);
    facts.plan_timeline = words.plan_timeline;
    facts.messages = words.messages;
    for (index, metric) in (0..).zip(&evidence.metrics) {
        if let MetricValue::Name(name) = &metric.value {
            facts.messages.metric_texts.insert(index, MessageValue::Text(name.clone()));
        }
    }
    let metrics = evidence
        .metrics
        .into_iter()
        .zip(words.metric_labels)
        .map(|(metric, label)| {
            let mut result = match metric.value {
                MetricValue::Number { value, unit } => Metric::new(label, value, unit),
                MetricValue::Text(value) | MetricValue::Name(value) => Metric::text(label, value),
            };
            if let Some(key) = metric.key {
                result = result.keyed(key.as_str());
            }
            result
        })
        .collect();
    Ok(Finding {
        id,
        check: declaration.id.clone(),
        category: verdict.category,
        severity: verdict.severity,
        actionability: verdict.actionability,
        confidence: verdict.confidence,
        title: words.title,
        summary: words.summary,
        subject,
        impact: Impact {
            score: score(evidence.impact.score, verdict.severity)?,
            db_time_share: evidence.impact.db_time_share,
            time_ms_per_day: evidence.impact.time_ms_per_day,
            label: words.impact_label,
            label_key: words.impact_label_key,
        },
        metrics,
        queries: evidence.queries,
        fix: words.fix,
        verify: words.verify,
        verification_basis: evidence.verification_basis,
        caveats: words.caveats,
        last_seen: evidence.last_seen,
        inactive: evidence.inactive,
        facts,
    })
}

pub fn severity_score(severity: Severity) -> f64 {
    match severity {
        Severity::High => 45.0,
        Severity::Medium => 22.0,
        Severity::Low => 8.0,
    }
}

pub fn share_score(share: f64) -> f64 {
    share.clamp(0.0, 1.0).sqrt() * 100.0
}

fn score(basis: ScoreBasis, severity: Severity) -> Result<f64> {
    let score = match basis {
        ScoreBasis::Severity => severity_score(severity),
        ScoreBasis::DatabaseTimeShare(share) if share.is_finite() => share_score(share),
        ScoreBasis::Explicit(score) if score.is_finite() => score,
        _ => return Err(EngineRefusal::InvalidSource.into()),
    };
    Ok(score)
}

/// Expose an implemented typed diagnosis through the portable object-safe check trait.
#[macro_export]
macro_rules! diagnose {
    ($check:ty $(,)?) => {
        impl $crate::Check for $check {
            fn declaration(&self) -> &$crate::CheckDecl {
                $crate::Diagnosis::declaration(self)
            }

            fn run(&self, scan: &$crate::Scan<'_>) -> $crate::Result<Vec<$crate::Finding>> {
                $crate::run_diagnosis(self, scan)
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use culprit_model::{SourceState, coverage::sources};

    use super::*;
    use crate::{
        evidence::requirements::{QueryMeasure, Requirement},
        test_support::ScanFixture,
    };

    /// "Nothing found" is a claim about the whole database, so anything unread leaves the check not assessed.
    #[test]
    fn a_check_is_assessed_only_when_all_it_needs_was_read() {
        let mut declaration = CheckDecl::new(
            CheckId::parse("example").unwrap(),
            Category::Queries,
            &[Requirement::Query(QueryMeasure::Work), Requirement::Settings],
            || CheckText { title: String::new(), description: String::new() },
        );
        let healthy = || ScanFixture::healthy().query("orders", "SELECT 1", |_| {}).setting("fsync", "on");
        let assessed = |declaration: &CheckDecl, fixture: ScanFixture| {
            let fixture = fixture.admit();
            declaration.can_assess_absence(&fixture.scan())
        };
        assert!(assessed(&declaration, healthy()));
        for name in [sources::WORKLOAD, sources::SETTINGS] {
            for state in [SourceState::Unavailable, SourceState::Partial] {
                assert!(!assessed(&declaration, healthy().source(name, state)), "{name} {state:?}");
            }
        }

        declaration.capabilities = &[Capability::StatementStats];
        assert!(assessed(&declaration, healthy()));
        declaration.capabilities = &[Capability::StatementStats, Capability::PlanCache];
        assert!(!assessed(&declaration, healthy()));
        declaration.capabilities = &[];
        declaration.applicability = Applicability::Where(|_| false);
        assert!(!assessed(&declaration, healthy()));
    }

    #[test]
    fn ranking_preserves_finite_explicit_scores_and_refuses_nonfinite_scores() {
        for value in [-12.0, 0.0, 124.5] {
            assert_eq!(score(ScoreBasis::Explicit(value), Severity::High).unwrap(), value);
        }
        for value in [f64::INFINITY, f64::NEG_INFINITY, f64::NAN] {
            assert!(score(ScoreBasis::Explicit(value), Severity::High).is_err());
        }
    }

    #[test]
    fn wording_overrides_require_an_empty_vector_or_an_exact_match() {
        let query = culprit_model::finding::QueryRef { id: "orders".into(), plan_node: None, note: None };
        let mut evidence = Evidence { queries: vec![query; 3], ..Default::default() };
        for (query_notes, accepted) in [(vec![], true), (vec![None; 3], true), (vec![None; 2], false)] {
            let mut words = Words { query_notes, ..Default::default() };
            assert_eq!(words.apply_evidence(&mut evidence).is_ok(), accepted);
        }
    }
}
