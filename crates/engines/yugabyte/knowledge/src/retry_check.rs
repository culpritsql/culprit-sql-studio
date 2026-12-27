//! Qualify exact retry counters against the captured statement and local member.
use crate::YugabyteCheck;
use culprit_check_kit::evidence::requirements::{QueryMeasure, Requirement};
use std::sync::LazyLock;

use crate::statement_metrics::DocdbStatementMetrics;

use crate::retries::{
    StatementRetryCounts, exact_calls, frequent, retry_recommendation, retry_summary, retry_title, retry_verdict,
};
use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence as CheckEvidence, Scan, Tense, Verdict,
    Wording, Words,
    evidence::{RateBasis, query_stopped},
};
use culprit_model::finding::{Category, QueryRef, Subject, SubjectKind};
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{
    Counter, EngineRefusal, Fix, NativeQueryIdentity, Result, SectionProvenance, SharedResourceIdentity, i18n::Message,
    t,
};

static APPLICABLE_ENGINES: &[culprit_model::EngineId] = &[culprit_yugabyte_portable::ID];

/// The exact native retry counts for one original query position and member.
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct RetryReading {
    pub query_position: usize,
    pub identity: NativeQueryIdentity,
    pub member: SharedResourceIdentity,
    pub counts: StatementRetryCounts,
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        YugabyteCheck::InternalRetries,
        Category::Queries,
        culprit_check_kit::who::MEASURED_STATEMENT,
        &[Requirement::Query(QueryMeasure::InternalRetries)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.internal_retries.info.title"),
            description: culprit_model::t!("check.internal_retries.info.description"),
        },
    );
    declaration.applicability = Applicability::Engines(APPLICABLE_ENGINES);
    declaration
});

pub struct InternalRetriesDiagnosis {
    evidence: Contributed<Vec<RetryReading>>,
}

impl InternalRetriesDiagnosis {
    pub fn bind(evidence: Contributed<Vec<RetryReading>>) -> Self {
        Self { evidence }
    }

    /// The retries of every application statement whose identity names the node that counted them.
    pub fn of_scan<'s>(
        origin: SectionProvenance,
        scan: &Scan<'s>,
        measured: impl Fn(usize) -> Option<&'s DocdbStatementMetrics>,
    ) -> Self {
        let rows = scan.application_queries().filter_map(|(query_position, query)| {
            let identity = query.native_identity.as_ref()?;
            let (member, counts) = measured(query_position)?.query_retries(&query.id, identity)?;
            Some(RetryReading { query_position, identity: identity.clone(), member, counts })
        });
        Self::bind(Contributed::new(origin, rows.collect()))
    }
}

impl Diagnosis for InternalRetriesDiagnosis {
    type Case<'s> = RetriedStatement<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let rows = scan.contribution(&self.evidence)?;
        let fields = scan.base().fields();
        let Some(workload) = fields.workload.as_ref() else {
            return if rows.is_empty() { Ok(Vec::new()) } else { Err(EngineRefusal::InvalidSource.into()) };
        };
        let owner = scan.engine().id();
        let complete = culprit_check_kit::evidence::complete_workload(workload, &fields.sources);
        let mut previous = None;
        let mut decisions = Vec::new();
        for row in rows {
            let query = workload.queries.get(row.query_position).ok_or(EngineRefusal::InvalidSource)?;
            if previous.is_some_and(|position| position >= row.query_position)
                || row.member.engine != owner
                || !row.member.is_valid()
                || !row.identity.is_valid()
                || query.native_identity.as_ref() != Some(&row.identity)
                || query.id != row.identity.query_id
                || crate::statements::counter_member(&row.identity).as_ref() != Some(&row.member)
            {
                return Err(EngineRefusal::InvalidSource.into());
            }
            previous = Some(row.query_position);
            if let Some(case) =
                qualify(query, &row.counts, &row.member, workload, query_stopped(workload, query, complete).is_some())
            {
                decisions.push(decision(case));
            }
        }
        Ok(decisions)
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(wording, case)
    }
}

culprit_check_kit::diagnose!(InternalRetriesDiagnosis);

pub struct RetriedStatement<'a> {
    query: &'a QueryStat,
    calls: u64,
    retries: Counter,
    conflicts: Option<Counter>,
    read_restarts: Option<Counter>,
    node: String,
    stopped: bool,
    totals: Option<Message>,
}

fn qualify<'a>(
    query: &'a QueryStat,
    counts: &StatementRetryCounts,
    member: &SharedResourceIdentity,
    workload: &Workload,
    stopped: bool,
) -> Option<RetriedStatement<'a>> {
    let retries = counts.checked_total()?;
    let calls = exact_calls(query.executions)?;
    frequent(calls, retries).then(|| RetriedStatement {
        query,
        calls,
        retries,
        conflicts: counts.conflicts,
        read_restarts: counts.read_restarts,
        node: member.native.id.clone(),
        stopped,
        totals: workload.scans_of(query).filter(|span| !span.is_recent(query)).map(|_| workload.window_message()),
    })
}

fn decision(case: RetriedStatement<'_>) -> Decision<RetriedStatement<'_>> {
    Decision {
        subject_key: case.query.id.clone(),
        subject: Subject { kind: SubjectKind::Query, name: case.query.id.clone() },
        evidence: CheckEvidence {
            queries: vec![QueryRef { id: case.query.id.clone(), plan_node: None, note: None }],
            ..Default::default()
        },
        facts: Default::default(),
        rate_basis: RateBasis::ObservedTotal,
        tense: if case.stopped { Tense::Historical } else { Tense::Current },
        case,
    }
}

fn verdict(case: &RetriedStatement<'_>) -> Verdict {
    let (severity, confidence, actionability) = retry_verdict(case.stopped);
    Verdict { severity, confidence, actionability, category: Category::Queries }
}

fn words(wording: &Wording<'_>, case: &RetriedStatement<'_>) -> Words {
    let (fix, verify) = retry_recommendation();
    Words {
        title: retry_title(&wording.query_handle_of(case.query).leading_words()),
        summary: retry_summary(case.calls, case.retries, case.conflicts, case.read_restarts, &case.node),
        caveats: case
            .totals
            .as_ref()
            .map(|basis| t!("check.temporary_work.totals_basis", basis = basis.render()))
            .into_iter()
            .collect(),
        fix: Some(Fix { summary: fix, sql: None, cost: None }),
        verify: vec![verify],
        ..Default::default()
    }
}
