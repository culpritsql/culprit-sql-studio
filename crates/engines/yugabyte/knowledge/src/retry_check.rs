//! Qualify exact retry counters against the captured statement and local member.
use crate::retries::{
    RetryCounts, exact_calls, frequent, retry_recommendation, retry_summary, retry_title, retry_verdict,
};
use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence as CheckEvidence, Scan, Tense, Verdict,
    Wording, Words,
    evidence::{RateBasis, query_stopped},
    statement_handle::Handle,
};
use culprit_model::finding::{Category, QueryRef, Subject, SubjectKind};
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{
    CheckId, Counter, EngineRefusal, Fix, NativeQueryIdentity, Result, SharedResourceIdentity, i18n::Message, t,
};

static APPLICABLE_ENGINES: &[culprit_model::EngineId] = &[culprit_yugabyte_portable::ID];

/// Native TServer identity shared by YSQL read contexts and statement-counter qualification. This is a member
/// identifier, not a process generation, database identity or proof of cluster-wide visibility.
pub fn node_member(node: &str) -> Option<SharedResourceIdentity> {
    use culprit_model::identity::{NativeIdentity, SharedResourceKind};
    (node.len() == 32
        && node.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && node.bytes().any(|byte| byte != b'0'))
    .then(|| SharedResourceIdentity {
        engine: culprit_yugabyte_portable::ID,
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new("yugabyte-tserver-uuid"),
        native: NativeIdentity::new(node),
    })
}

pub fn statement_counter_member(identity: &NativeQueryIdentity) -> Option<SharedResourceIdentity> {
    fn oid(value: &str) -> bool {
        value.parse::<u32>().ok().is_some_and(|number| number > 0 && number.to_string() == value)
    }
    if !identity.is_valid()
        || !identity.query_id.parse::<i64>().ok().is_some_and(|value| value.to_string() == identity.query_id)
        || !identity.qualifiers.get("database_oid").is_some_and(|value| oid(value))
        || !identity.qualifiers.get("userid").is_some_and(|value| oid(value))
        || identity.qualifiers.get("toplevel").is_some_and(|value| !matches!(value.as_str(), "true" | "false"))
    {
        return None;
    }
    node_member(identity.qualifiers.get("node")?)
}

/// The exact native retry counts for one original query position and member.
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct RetryReading {
    pub query_position: usize,
    pub identity: NativeQueryIdentity,
    pub member: SharedResourceIdentity,
    pub counts: RetryCounts,
}

pub struct InternalRetriesDiagnosis {
    evidence: Contributed<Vec<RetryReading>>,
    declaration: CheckDecl,
    handle: fn(&QueryStat) -> Handle,
}

impl InternalRetriesDiagnosis {
    pub fn declaration() -> CheckDecl {
        let id = CheckId::parse("internal-retries").expect("declared check ID");
        let mut declaration = CheckDecl::new(id, Category::Queries);
        declaration.applicability = Applicability::Engines(APPLICABLE_ENGINES);
        declaration
    }

    pub fn bind(evidence: Contributed<Vec<RetryReading>>, handle: fn(&QueryStat) -> Handle) -> Self {
        let declaration = Self::declaration();
        Self { evidence, declaration, handle }
    }
}

impl Diagnosis for InternalRetriesDiagnosis {
    type Case<'s> = RetriedStatement<'s>;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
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
                || statement_counter_member(&row.identity).as_ref() != Some(&row.member)
            {
                return Err(EngineRefusal::InvalidSource.into());
            }
            previous = Some(row.query_position);
            if let Some(case) = qualify(
                query,
                &row.counts,
                &row.member,
                workload,
                query_stopped(workload, query, complete).is_some(),
                self.handle,
            ) {
                decisions.push(decision(case));
            }
        }
        Ok(decisions)
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(InternalRetriesDiagnosis);

pub struct RetriedStatement<'a> {
    query_id: &'a str,
    query_handle: Handle,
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
    counts: &RetryCounts,
    member: &SharedResourceIdentity,
    workload: &Workload,
    stopped: bool,
    handle: fn(&QueryStat) -> Handle,
) -> Option<RetriedStatement<'a>> {
    let retries = counts.checked_total()?;
    let calls = exact_calls(query.executions)?;
    frequent(calls, retries).then(|| RetriedStatement {
        query_id: &query.id,
        query_handle: handle(query),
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
        subject_key: case.query_id.to_owned(),
        subject: Subject { kind: SubjectKind::Query, name: case.query_id.into() },
        evidence: CheckEvidence {
            queries: vec![QueryRef { id: case.query_id.to_owned(), plan_node: None, note: None }],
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

fn words(case: &RetriedStatement<'_>) -> Words {
    let (fix, verify) = retry_recommendation();
    Words {
        title: retry_title(&capitalize(&case.query_handle.words())),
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

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map(|c| c.to_uppercase().collect::<String>() + chars.as_str()).unwrap_or_default()
}
