use culprit_model::{
    Capability, CheckId, Engine, EngineId, EngineRefusal, FindingId, Fix, Metric, MetricKey, Result, Severity,
    SharedResourceIdentity, SharedResourceKind, Unit, UtcInstant,
    finding::{
        Actionability, Category, CheckInfo, Confidence, DashboardSignalSlot, ElapsedTimeExplanation, Finding,
        FindingFacts, FindingRole, Impact, IndexAdviceRole, QueryRef, Subject, SubjectKind, VerificationBasis,
    },
    format,
    i18n::MessageValue,
    outlook::LimitReading,
    t,
    workload::share::WorkMeasure,
};

use culprit_protocol::derived_diagnosis::responsibility::Responsibility;
use std::collections::BTreeMap;

use crate::{
    ListedCheck, Scan, SharedCheck, Wording,
    engine_policy::AnalysisPolicies,
    evidence::{
        RateBasis,
        requirements::{self, Requirement},
    },
    outlook::fullest,
    statement_work,
};

#[derive(Clone, Copy)]
pub enum Applicability {
    All,
    Engines(&'static [EngineId]),
    Where(fn(Engine) -> bool),
    /// The engines whose policy lists this check run it.
    OptIn,
}

/// What a check may judge. A check that says nothing judges one database.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Judges {
    #[default]
    OneDatabase,
    /// Also evidence that belongs to a server, pool, cluster or node as a whole. The finding then names it.
    WholeServerToo,
    /// Also what a server recorded about its databases. Each finding is about the ones that its evidence names.
    RecordsOfAServerToo,
}

impl Judges {
    pub fn covers(self, whole_server: Option<&SharedResourceIdentity>) -> bool {
        whole_server.is_none() || self != Self::OneDatabase
    }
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

/// What was kept of the hours before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SavedHours {
    /// How long statements waited for each other.
    ContendedTime,
    /// How much run time the same days of several weeks had.
    GrowingWork,
    /// What many sessions waited for at once.
    RepeatedWaits,
    /// How long statements were active, estimated from samples.
    SampledHours,
}

/// Static semantics for registration, evidence assessment, refinement, and views.
#[derive(Clone)]
pub struct CheckDecl {
    pub id: CheckId,
    pub category: Category,
    /// Who or what can be responsible for the problem, and what a reader is told as long as nobody is known.
    pub responsible: Responsibility,
    pub text: fn() -> CheckText,
    pub applicability: Applicability,
    pub judges: Judges,
    /// It compares hours. Where nobody keeps them, such as in a scan, it doesn't run and has nothing to say.
    pub needs_hours: Option<SavedHours>,
    pub capabilities: &'static [Capability],
    pub requires: &'static [Requirement<'static>],
    /// Its findings are about so much of this work of one statement, and the measured row of that statement proves who did
    /// it. `None` if they show something else, such as the shape of a plan.
    pub work: Option<WorkMeasure>,
    pub refine_role: Option<FindingRole>,
    pub dashboard_slot: Option<DashboardSignalSlot>,
    pub explains_elapsed_time: Option<ElapsedTimeExplanation>,
    pub index_advice: Option<IndexAdviceRole>,
    pub graded_signal: Option<GradedSignal>,
    pub signal_grade_kind: SignalGradeKind,
}

impl CheckDecl {
    pub fn new(
        check: impl ListedCheck,
        category: Category,
        responsible: Responsibility,
        requires: &'static [Requirement<'static>],
        text: fn() -> CheckText,
    ) -> Self {
        Self {
            id: check.id(),
            category,
            responsible,
            text,
            applicability: Applicability::All,
            judges: Judges::OneDatabase,
            needs_hours: None,
            capabilities: &[],
            requires,
            work: None,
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
    pub fn applies(&self, engine: Engine, opted_in: &[SharedCheck]) -> bool {
        match self.applicability {
            Applicability::All => true,
            Applicability::Engines(ids) => ids.contains(&engine.id()),
            Applicability::Where(applies) => applies(engine),
            Applicability::OptIn => opted_in.iter().any(|check| self.id == check.name()),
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
                    | culprit_model::check_evidence::CheckEvidence::OfWholeServer(_)
                    | culprit_model::check_evidence::CheckEvidence::Queries { reason: None, .. }
            )
    }
}

pub trait Check: Send + Sync {
    fn declaration(&self) -> &CheckDecl;
    fn run(&self, scan: &Scan<'_>) -> Result<Findings>;
}

/// What a check found in one scan.
#[derive(Clone, Debug, PartialEq)]
pub struct Findings<T = Finding> {
    pub listed: Vec<T>,
    /// The check found these too, but its list has room for the worst only. They are not gone.
    pub unlisted: Vec<FindingId>,
    /// What it measured of things that can become full, also of those that are nearly empty.
    pub limits: Vec<LimitReading>,
}

impl<T> Findings<T> {
    pub fn map<U>(self, map: impl FnMut(T) -> U) -> Findings<U> {
        Findings { listed: self.listed.into_iter().map(map).collect(), unlisted: self.unlisted, limits: self.limits }
    }

    pub fn extend(&mut self, other: Self) {
        self.listed.extend(other.listed);
        self.unlisted.extend(other.unlisted);
        self.limits.extend(other.limits);
    }
}

impl<T> Default for Findings<T> {
    fn default() -> Self {
        Vec::new().into()
    }
}

impl<T> From<Vec<T>> for Findings<T> {
    fn from(listed: Vec<T>) -> Self {
        Self { listed, unlisted: Vec::new(), limits: Vec::new() }
    }
}

/// The first few of what one finding mentions, such as its statements. A list of cases is cut by [`Diagnosis::list`].
pub fn first_few<T>(most: usize, mentioned: impl IntoIterator<Item = T>) -> Vec<T> {
    mentioned.into_iter().take(most).collect()
}

/// A list with room for the worst cases of a check only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorstCases {
    pub most: usize,
    /// Tells apart cases of one check that don't compete for the same places.
    pub of: &'static str,
}

impl WorstCases {
    pub const fn first(most: usize) -> Self {
        Self { most, of: "" }
    }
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
    /// What it can say of things that can become full. Later scans compare with it, so it doesn't matter how much of the
    /// room is used. A check that judges no limit has nothing to say.
    fn limits(&self, _: &Scan<'_>) -> Result<Vec<LimitReading>> {
        Ok(Vec::new())
    }
    /// Every case, the worst first. Leave none out because there are many: [`Diagnosis::list`] does that.
    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>>;
    /// The list this case competes for, if a report has room for the worst only. The kit cuts the list, keeps the IDs of
    /// the others, so that nobody takes them for fixed, and says in each listed finding how many there are.
    fn list(&self, _: &Self::Case<'_>) -> Option<WorstCases> {
        None
    }
    fn verdict(&self, case: &Self::Case<'_>) -> Verdict;
    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words;
}

pub fn run_diagnosis<D: Diagnosis>(diagnosis: &D, scan: &Scan<'_>) -> Result<Findings> {
    let mut found = Findings::default();
    if !scan.runs(diagnosis.declaration()) {
        return Ok(found);
    }
    found.limits = fullest(diagnosis.limits(scan)?);
    let decisions = diagnosis.decide(scan)?;
    let mut cases = BTreeMap::new();
    for list in decisions.iter().filter_map(|decision| diagnosis.list(&decision.case)) {
        *cases.entry(list.of).or_insert(0) += 1;
    }
    let mut places = BTreeMap::new();
    for decision in decisions {
        let mut cut = None;
        if let Some(WorstCases { most, of }) = diagnosis.list(&decision.case) {
            let taken = places.entry(of).or_insert(0);
            if *taken == most {
                found.unlisted.push(FindingId::new(diagnosis.finding_family(&decision.case), &decision.subject_key)?);
                continue;
            }
            *taken += 1;
            cut = Some(CutList { listed: most, found: cases[of] }).filter(|list| list.found > list.listed);
        }
        found.listed.push(word_listed(diagnosis, scan, decision, cut)?);
    }
    Ok(found)
}

/// A list that had no room for all the cases of its check.
#[derive(Clone, Copy)]
struct CutList {
    listed: usize,
    found: usize,
}

impl CutList {
    fn said(self) -> String {
        let [listed, found] = [self.listed, self.found].map(|cases| format::count(cases as f64));
        t!("check.list.worst_of", listed = listed, found = found)
    }
}

/// Render one decision from an admitted scan with the same checks as a complete diagnosis run.
pub fn word_decision<'s, D: Diagnosis>(
    diagnosis: &D,
    scan: &Scan<'s>,
    decision: Decision<D::Case<'s>>,
) -> Result<Finding> {
    word_listed(diagnosis, scan, decision, None)
}

fn word_listed<'s, D: Diagnosis>(
    diagnosis: &D,
    scan: &Scan<'s>,
    mut decision: Decision<D::Case<'s>>,
    cut: Option<CutList>,
) -> Result<Finding> {
    let id = FindingId::new(diagnosis.finding_family(&decision.case), &decision.subject_key)?;
    let verdict = diagnosis.verdict(&decision.case);
    let whole_server = scan.whole_server();
    if let Some(server) = whole_server
        && decision.subject.kind == SubjectKind::Database
    {
        decision.subject = Subject { kind: SubjectKind::Server, name: server.native.id.clone() };
    }
    let word = || {
        let wording = Wording::for_decision(scan, decision.rate_basis, decision.tense);
        let mut words = diagnosis.word(&wording, &decision.case);
        if let Some(server) = whole_server.filter(|_| diagnosis.declaration().judges == Judges::WholeServerToo) {
            words.summary = [words.summary, every_database_of(server)].join(" ");
        }
        words.caveats.extend(cut.map(CutList::said));
        build_finding(diagnosis.declaration(), scan, id.clone(), &decision, verdict, words)
    };
    let mut finding = word()?;
    let (recorded, recording) = culprit_model::i18n::record(word);
    crate::recipes::keep_recipes(&mut finding, &recorded?, &recording);
    Ok(finding)
}

/// No check words this itself, so a finding about a whole server never passes for one about a single database.
fn every_database_of(server: &SharedResourceIdentity) -> String {
    let kind = match server.kind {
        SharedResourceKind::Instance => "server",
        SharedResourceKind::Pool => "pool",
        SharedResourceKind::Cluster => "cluster",
        SharedResourceKind::Node => "node",
    };
    t!("check.scope.every_database", kind = kind, name = &server.native.id)
}

fn build_finding<Case>(
    declaration: &CheckDecl,
    scan: &Scan<'_>,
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
    if facts.query_part.is_none()
        && let Some(measure) = declaration.work
        && let Some(found) = statement_work::found_in(scan, &decision.evidence.queries, measure)
    {
        facts.query_part = Some(found.part);
        facts.query_share = found.run_time.map(Box::new);
    }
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

            fn run(&self, scan: &$crate::Scan<'_>) -> $crate::Result<$crate::Findings> {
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
    use culprit_model::workload::family::RecordedWork;

    /// "Nothing found" is a claim about the whole database, so anything unread leaves the check not assessed.
    #[test]
    fn a_check_is_assessed_only_when_all_it_needs_was_read() {
        let mut declaration = CheckDecl::new(
            SharedCheck::HeavyQuery,
            Category::Queries,
            crate::who::MEASURED_STATEMENT,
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
    fn a_missing_share_is_only_told_where_everybodys_work_was_measured() {
        use culprit_model::workload::share::WorkMeasure::{Cpu, Elapsed};
        let text = || CheckText { title: String::new(), description: String::new() };
        let judging = |requires| {
            CheckDecl::new(SharedCheck::WorkShare, Category::Queries, crate::who::MEASURED_STATEMENT, requires, text)
        };
        let time = judging(&[Requirement::Query(QueryMeasure::Shares(&[Elapsed]))]);
        let both = judging(&[Requirement::Query(QueryMeasure::Shares(&[Elapsed, Cpu]))]);
        let work = |cpu_ms| RecordedWork { elapsed_ms: Some(5_000.0), cpu_ms, ..RecordedWork::nothing() };
        let query = || ScanFixture::healthy().query("orders", "SELECT 1", |_| {});
        let ranked = |cpu_ms| query().recorded_statement("0A", &[("orders", work(cpu_ms))]);
        let assessed = |declaration: &CheckDecl, fixture: ScanFixture| {
            let fixture = fixture.admit();
            declaration.can_assess_absence(&fixture.scan())
        };
        assert!(assessed(&time, ranked(None)) && assessed(&both, ranked(Some(1.0))));
        assert!(!assessed(&both, ranked(None)), "nobody measured the time on a processor");
        assert!(!assessed(&time, query()), "nobody ranked the statements");
        let unnamed = ranked(None).workload(|workload| workload.queries[0].statement = None);
        assert!(!assessed(&time, unnamed), "nobody says which statement the query is");
        let unranked = ranked(None).workload(|workload| workload.contributors = None);
        assert!(!assessed(&judging(&[Requirement::Query(QueryMeasure::Work)]), unranked), "the ranking got lost");
    }

    #[test]
    fn a_finding_infers_measured_work_only_when_the_check_has_not_identified_a_role() {
        use culprit_model::{finding::QueryPart, workload::family::FamilyBasis};

        let mut declaration = CheckDecl::new(
            SharedCheck::HeavyQuery,
            Category::Queries,
            crate::who::MEASURED_STATEMENT,
            &[Requirement::Query(QueryMeasure::Work)],
            || CheckText { title: String::new(), description: String::new() },
        );
        declaration.work = Some(WorkMeasure::Elapsed);
        let fixture = ScanFixture::healthy().query("orders", "SELECT * FROM orders", |_| {}).admit();
        let finding = |query_part| {
            let query = QueryRef { id: "orders".into(), plan_node: None, note: None };
            let decision = Decision {
                case: (),
                subject_key: query.id.clone(),
                subject: Subject { kind: SubjectKind::Query, name: query.id.clone() },
                evidence: Evidence { queries: vec![query], ..Default::default() },
                facts: FindingFacts { query_part, ..Default::default() },
                rate_basis: RateBasis::Unknown,
                tense: Tense::Current,
            };
            let verdict = Verdict {
                severity: Severity::High,
                confidence: Confidence::High,
                actionability: Actionability::NeedsAttention,
                category: Category::Queries,
            };
            let id = FindingId::new(&declaration.id, &decision.subject_key).unwrap();
            build_finding(&declaration, &fixture.scan(), id, &decision, verdict, Words::default()).unwrap().facts
        };
        let measured = finding(None);
        assert_eq!(measured.query_part, Some(QueryPart::DidTheWork { basis: FamilyBasis::VerifiedDefinition }));
        assert!(measured.query_share.is_some());
        let waiting = finding(Some(QueryPart::HadTheTrouble));
        assert_eq!(waiting.query_part, Some(QueryPart::HadTheTrouble));
        assert!(waiting.query_share.is_none());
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
