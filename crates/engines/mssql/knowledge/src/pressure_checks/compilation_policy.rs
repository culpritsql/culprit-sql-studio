//! Select and explain observed statement recompilation policy without attributing current pressure.

use crate::MssqlCheck;
use crate::query_store::compilation::{
    MssqlQueryCompilation,
    report::BoundCompilationCase,
    view::{
        CompilationCoverage, RepeatedRecompile, compilation_summary, metrics, recompile_title,
        repeated_recompile_with_statement,
    },
};
use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, MetricEvidence, MetricValue, Scan, Tense,
    Verdict, Wording, Words, WorstCases, evidence::requirements::Requirement,
};
use culprit_model::finding::{
    Actionability, Category, Confidence, FindingFacts, QueryRef, Subject, SubjectKind, VerificationBasis,
    WorkloadDependency,
};
use culprit_model::{EngineOwners, Fix, MetricKey, Result, SectionProvenance, Severity, key, t};
use std::sync::LazyLock;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        MssqlCheck::CompilationPolicy,
        Category::Queries,
        culprit_check_kit::who::MEASURED_STATEMENT,
        &[
            Requirement::Source(crate::read_sources::query_store::QUERY_COMPILATION.id),
            Requirement::Incomplete(culprit_model::key!("evidence.compilation_policy_historical")),
        ],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.compilation_policy.info.title"),
            description: culprit_model::t!("check.compilation_policy.info.description"),
        },
    );
    declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
    // The statement asks for a new plan on every run in its own text, with OPTION (RECOMPILE), and the fix is to take that
    // out of it. No setting changes it.
    declaration.work = Some(culprit_model::workload::share::WorkMeasure::Planning);
    declaration
});

#[derive(Clone)]
pub struct CompilationPolicyDiagnosis<'a>(Contributed<Vec<RecordedRecompilation<'a>>>);
impl<'a> CompilationPolicyDiagnosis<'a> {
    pub(super) fn bind(origin: SectionProvenance, mut cases: Vec<RecordedRecompilation<'a>>) -> Self {
        cases.sort_by(|left, right| {
            right
                .recompile
                .total_milliseconds
                .total_cmp(&left.recompile.total_milliseconds)
                .then_with(|| left.key.cmp(right.key))
        });
        Self(Contributed::new(origin, cases))
    }
}

#[derive(Clone, EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct RecordedRecompilation<'a> {
    key: &'a str,
    native: &'a MssqlQueryCompilation,
    first_compile_at: String,
    query_id: Option<&'a str>,
    coverage: CompilationCoverage,
    recompile: RepeatedRecompile<'a>,
    count: u64,
}
impl<'a> RecordedRecompilation<'a> {
    pub(super) fn observed(
        case: BoundCompilationCase<'a>,
        query: Option<&'a culprit_model::workload::QueryStat>,
        coverage: CompilationCoverage,
    ) -> Option<Self> {
        if query.and_then(culprit_check_kit::workload_finding::comparable_planning_time).is_some() {
            return None;
        }
        let native = case.native;
        let recompile = repeated_recompile_with_statement(native, case.count, &native.statement, native.origin)?;
        Some(Self {
            key: case.observation_key,
            native,
            first_compile_at: case.first_compile_at,
            query_id: query.map(|query| query.id.as_str()),
            coverage,
            recompile,
            count: case.count,
        })
    }
}

impl<'a> Diagnosis for CompilationPolicyDiagnosis<'a> {
    type Case<'s> = RecordedRecompilation<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn list(&self, _: &Self::Case<'_>) -> Option<WorstCases> {
        Some(WorstCases::first(5))
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let cases = scan.contribution(&self.0)?;
        Ok(cases.iter().cloned().map(|case| decision(case, &scan.server().database)).collect())
    }

    fn verdict(&self, _: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: Category::Queries,
            severity: Severity::Low,
            confidence: Confidence::High,
            actionability: Actionability::Information,
        }
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(CompilationPolicyDiagnosis<'_>);

fn decision<'a>(case: RecordedRecompilation<'a>, database: &str) -> Decision<RecordedRecompilation<'a>> {
    let query = case.query_id;
    let (kind, name) = query.map_or((SubjectKind::Database, database), |id| (SubjectKind::Query, id));
    Decision {
        subject_key: case.key.to_owned(),
        subject: Subject { kind, name: name.into() },
        evidence: Evidence {
            metrics: metrics(case.native, &case.first_compile_at, Some(case.recompile))
                .into_iter()
                .map(|(key, value)| MetricEvidence {
                    key: Some(MetricKey::parse(key).expect("declared check metric")),
                    value: MetricValue::Text(value.raw()),
                })
                .collect(),
            queries: query.into_iter().map(|id| QueryRef { id: id.to_owned(), plan_node: None, note: None }).collect(),
            verification_basis: VerificationBasis::CounterChange,
            ..Default::default()
        },
        facts: FindingFacts { workload_dependency: Some(WorkloadDependency::Independent), ..Default::default() },
        rate_basis: Default::default(),
        tense: Tense::Historical,
        case,
    }
}

fn words(case: &RecordedRecompilation<'_>) -> Words {
    let caveats = case.coverage.limitations(true).iter().map(ToString::to_string).collect();
    let row = case.native;
    let explanation = compilation_summary(case.count, Some(case.recompile.total_milliseconds), row.memory.is_none());
    let (metric_labels, metric_texts) = metrics(row, &case.first_compile_at, Some(case.recompile))
        .into_iter()
        .map(|(key, value)| (culprit_model::i18n::t(key, &[]), value.word()))
        .unzip();
    Words {
        title: recompile_title(case.recompile.statement),
        summary: explanation.render(),
        fix: Some(Fix { summary: t!("check.planning_time.fix.recompile_hint"), sql: None, cost: None }),
        verify: vec![t!("view.compilation.verify.recompile")],
        caveats,
        impact_label_key: key!("check.compilation_policy.impact").into(),
        impact_label: t!("check.compilation_policy.impact"),
        metric_labels,
        metric_texts,
        ..Default::default()
    }
}
