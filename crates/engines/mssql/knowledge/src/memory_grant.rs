//! Decide whether a qualified SQL Server cache entry records disproportionate memory grants.

use crate::MssqlCheck;
use crate::plan_cache::{
    grants::{
        GrantEntry, RetainedGrantRead, StatementGrantSnapshot, StatementGrantStatistics, snapshot::retained_reads,
    },
    runtime::read::StatementSource,
};
use culprit_mssql_portable::reports::statements::StatementGrantReference;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, Findings, MetricEvidence, MetricValue, Scan,
    Tense, Verdict, Wording, Words, WorstCases, evidence::requirements::Requirement, workload_finding::number,
};
use culprit_model::{
    CaptureIdentity, Counter, Fix, Metric, MetricKey, OriginalDigest, Result, SectionProvenance, Severity, SourceState,
    Unit,
    finding::{
        Actionability, Category, Confidence, FindingFacts, Subject, SubjectKind, VerificationBasis, WorkloadDependency,
    },
    format,
    i18n::{Message, MessageValue},
    key, message,
    plan::DefinitionPayload,
    t,
};

const STATEMENT_TITLE_CHARACTERS: usize = 160;

#[derive(Clone, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
struct RetainedEntry<'a> {
    snapshot_key: String,
    capture: &'a CaptureIdentity,
    entry_key: String,
    entry_proof: OriginalDigest,
    grant: GrantEntry<'a>,
    qualified: bool,
    state: SourceState,
    outcome: Option<SourceState>,
}

impl RetainedEntry<'_> {
    fn reference(&self) -> StatementGrantReference {
        StatementGrantReference {
            snapshot_key: self.snapshot_key.clone(),
            observation_key: self.grant.observation_key.clone(),
            capture: self.capture.clone(),
            identity: self.grant.row.context.identity.clone(),
        }
    }
}

pub(crate) struct GrantWords {
    pub title: Message,
    pub explanation: Message,
    pub metrics: Vec<Metric>,
    pub investigation: Message,
    pub verify: Message,
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        MssqlCheck::MemoryGrant,
        Category::Queries,
        culprit_check_kit::who::MEASURED_STATEMENT,
        &[
            Requirement::Source(crate::read_sources::activity::STATEMENT_GRANTS.id),
            Requirement::Incomplete(culprit_model::key!("evidence.statement_grants_historical")),
        ],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.memory_grant.info.title"),
            description: culprit_model::t!("check.memory_grant.info.description"),
        },
    );
    declaration.applicability = Applicability::Engines(&OWNERS);
    declaration
});

static OWNERS: [culprit_model::EngineId; 1] = [crate::ID];
pub struct MemoryGrantDiagnosis<'a>(Contributed<Vec<RetainedEntry<'a>>>);

impl<'a> MemoryGrantDiagnosis<'a> {
    pub fn bind<Source: StatementSource + 'a>(
        origin: SectionProvenance,
        reads: impl IntoIterator<Item = &'a StatementGrantSnapshot<Source>>,
        outcome: Option<SourceState>,
    ) -> Self {
        let entries = retained_reads(reads)
            .filter_map(Result::ok)
            .filter_map(|read| retained_entries(read, outcome))
            .flatten()
            .collect();
        Self(Contributed::new(origin, entries))
    }

    pub fn run_with_receipts(
        &self,
        scan: &Scan<'_>,
    ) -> Result<Findings<(culprit_check_kit::Finding, StatementGrantReference)>> {
        culprit_check_kit::run_diagnosis_with(self, scan, |case| case.entry.reference())
    }
}

fn retained_entries<'a>(read: RetainedGrantRead<'a>, outcome: Option<SourceState>) -> Option<Vec<RetainedEntry<'a>>> {
    read.entries(true)?
        .into_iter()
        .filter(|entry| !entry.row.context.origin.is_culprit())
        .map(|entry| {
            Some(RetainedEntry {
                snapshot_key: read.snapshot_key.clone(),
                capture: read.capture,
                entry_key: entry.entry_key(&read.scope_key).ok()?,
                entry_proof: entry.entry_proof(&read.scope_key).ok()?,
                grant: entry,
                qualified: read.qualified,
                state: read.coverage.state,
                outcome,
            })
        })
        .collect()
}

pub struct RecordedImbalance<'a> {
    entry: RetainedEntry<'a>,
    averages: GrantAverages,
}

impl<'a> Diagnosis for MemoryGrantDiagnosis<'a> {
    type Case<'s> = RecordedImbalance<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn list(&self, _: &Self::Case<'_>) -> Option<WorstCases> {
        Some(WorstCases::first(5))
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let entries = scan.contribution(&self.0)?;
        let mut cases = entries
            .iter()
            .filter_map(|entry| match usage(entry.grant.row) {
                GrantUse::RecordedImbalance(averages) => Some((entry, averages)),
                _ => None,
            })
            .collect::<Vec<_>>();
        cases.sort_by(|(left, a), (right, b)| {
            (b.granted_kibibytes - b.used_kibibytes)
                .total_cmp(&(a.granted_kibibytes - a.used_kibibytes))
                .then_with(|| (&left.entry_key, &left.snapshot_key).cmp(&(&right.entry_key, &right.snapshot_key)))
        });
        let mut unique = BTreeSet::new();
        let mut named = BTreeMap::<&str, u32>::new();
        Ok(cases
            .into_iter()
            .filter(|(entry, _)| unique.insert(&entry.entry_proof))
            .map(|(entry, averages)| {
                let before = named.entry(&entry.entry_key).or_default();
                *before += 1;
                let subject_key = match *before {
                    1 => entry.entry_key.clone(),
                    place => format!("{}-{place}", entry.entry_key),
                };
                let subject = Subject { kind: SubjectKind::Query, name: subject_key.clone() };
                let metrics = metrics(entry.grant.row, averages);
                let case = RecordedImbalance { entry: entry.clone(), averages };
                let facts = FindingFacts {
                    focuses_plan_view: true,
                    workload_dependency: Some(WorkloadDependency::Independent),
                    ..Default::default()
                };
                let evidence =
                    Evidence { metrics, verification_basis: VerificationBasis::CounterChange, ..Default::default() };
                Decision {
                    case,
                    subject_key,
                    subject,
                    facts,
                    evidence,
                    tense: Tense::Historical,
                    rate_basis: Default::default(),
                }
            })
            .collect())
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
        let entry = &case.entry;
        let render = grant_words(entry.grant.row, GrantUse::RecordedImbalance(case.averages));
        let states = std::iter::once(entry.state).chain(entry.outcome).collect::<Vec<_>>();
        let caveats = limitations(entry.qualified, entry.outcome.is_some(), &states);
        let (metric_labels, metric_texts) =
            render.metrics.into_iter().map(|metric| (metric.label, metric.text)).unzip();
        Words {
            title: render.title.render(),
            summary: render.explanation.render(),
            fix: Some(Fix { summary: render.investigation.render(), sql: None, cost: None }),
            verify: vec![render.verify.render()],
            caveats: caveats.iter().map(Message::render).collect(),
            impact_label_key: key!("check.memory_grant.impact.recorded").into(),
            impact_label: t!("check.memory_grant.impact.recorded"),
            metric_labels,
            metric_texts,
            ..Default::default()
        }
    }
}

fn metrics(row: &StatementGrantStatistics, averages: GrantAverages) -> Vec<MetricEvidence> {
    let mut metrics = vec![
        number(key!("check.memory_grant.metric.reserved"), averages.granted_kibibytes * 1024.0, Unit::Bytes),
        number(key!("check.memory_grant.metric.used"), averages.used_kibibytes * 1024.0, Unit::Bytes),
    ];
    let append = |metrics: &mut Vec<MetricEvidence>, key, value: Option<Counter>| {
        if let Some(value) = value {
            metrics.push(MetricEvidence {
                key: Some(MetricKey::parse(key).expect("a declared metric key")),
                value: MetricValue::Text(value.into()),
            });
        }
    };
    append(&mut metrics, key!("check.memory_grant.metric.runs"), row.executions);
    for (key, value) in row.extrema() {
        append(&mut metrics, key, value);
    }
    metrics
}

impl StatementGrantStatistics {
    fn extrema(&self) -> [(&'static str, Option<Counter>); 8] {
        [
            (key!("view.statement_grants.metric.total_grant"), self.total_grant_kibibytes),
            (key!("view.statement_grants.metric.total_used"), self.total_used_kibibytes),
            (key!("view.statement_grants.metric.last_grant"), self.last_grant_kibibytes),
            (key!("view.statement_grants.metric.last_used"), self.last_used_kibibytes),
            (key!("view.statement_grants.metric.min_grant"), self.min_grant_kibibytes),
            (key!("view.statement_grants.metric.min_used"), self.min_used_kibibytes),
            (key!("view.statement_grants.metric.max_grant"), self.max_grant_kibibytes),
            (key!("view.statement_grants.metric.max_used"), self.max_used_kibibytes),
        ]
    }
}

/// Fewer runs don't say what a statement usually does.
pub(crate) const MIN_RECORDED_EXECUTIONS: u64 = 5;
const MIN_AVERAGE_GRANT_KIBIBYTES: u128 = 50 * 1024;
const LOW_USE_DENOMINATOR: u128 = 4;

#[derive(Clone, Copy)]
pub(crate) struct GrantAverages {
    granted_kibibytes: f64,
    used_kibibytes: f64,
}

#[derive(Clone, Copy)]
pub(crate) enum GrantUse {
    RecordedImbalance(GrantAverages),
    RecordedUse(GrantAverages),
    CountersUnavailable,
}

pub(crate) fn usage(row: &StatementGrantStatistics) -> GrantUse {
    let Some((executions, granted, used)) = measured_totals(row) else { return GrantUse::CountersUnavailable };
    let averages = GrantAverages {
        granted_kibibytes: granted as f64 / executions as f64,
        used_kibibytes: used as f64 / executions as f64,
    };
    // Decide on exact native integers. Floating-point means are presentation only, never threshold authority.
    if executions >= MIN_RECORDED_EXECUTIONS
        && u128::from(granted) >= MIN_AVERAGE_GRANT_KIBIBYTES * u128::from(executions)
        && u128::from(used) * LOW_USE_DENOMINATOR <= u128::from(granted)
    {
        GrantUse::RecordedImbalance(averages)
    } else {
        GrantUse::RecordedUse(averages)
    }
}

fn measured_totals(row: &StatementGrantStatistics) -> Option<(u64, u64, u64)> {
    let executions = row.executions?.get();
    (executions > 0).then_some((executions, row.total_grant_kibibytes?.get(), row.total_used_kibibytes?.get()))
}
pub(crate) fn limitations(qualified: bool, source_known: bool, states: &[SourceState]) -> Vec<Message> {
    let mut limitations = vec![
        message!("view.statement_grants.limit.history"),
        message!("view.statement_grants.limit.attribution"),
        message!("view.statement_grants.limit.extrema"),
    ];
    if !qualified {
        limitations.push(message!("view.statement_grants.limit.owner"));
    }
    if !source_known {
        limitations.push(message!("view.statement_grants.limit.source_unknown"));
    }
    for (state, message) in [
        (SourceState::Partial, message!("view.statement_grants.limit.source_partial")),
        (SourceState::Unavailable, message!("view.statement_grants.limit.source_unavailable")),
        (SourceState::NotApplicable, message!("view.statement_grants.limit.source_not_applicable")),
    ] {
        if states.contains(&state) {
            limitations.push(message);
        }
    }
    limitations
}

pub(crate) fn grant_words(row: &StatementGrantStatistics, usage: GrantUse) -> GrantWords {
    let mut metrics = Vec::new();
    let mut explanation = vec![match usage {
        GrantUse::RecordedImbalance(averages) | GrantUse::RecordedUse(averages) => {
            metrics.extend([
                Metric::said(
                    key!("check.memory_grant.metric.reserved"),
                    averages.granted_kibibytes * 1024.0,
                    Unit::Bytes,
                ),
                Metric::said(key!("check.memory_grant.metric.used"), averages.used_kibibytes * 1024.0, Unit::Bytes),
            ]);
            message!(
                "view.statement_grants.entry.averages",
                granted = MessageValue::Bytes(averages.granted_kibibytes * 1024.0),
                used = MessageValue::Bytes(averages.used_kibibytes * 1024.0),
                count = MessageValue::Digits(row.executions.map(String::from).unwrap_or_default())
            )
        }
        GrantUse::CountersUnavailable => message!("view.statement_grants.entry.unmeasured"),
    }];
    if matches!(usage, GrantUse::RecordedImbalance(_)) {
        explanation.push(message!("view.statement_grants.entry.imbalance"));
    }
    if let Some(executions) = row.executions {
        metrics.push(Metric::said_text(key!("check.memory_grant.metric.runs"), format::digits(executions.into())));
    }
    for (label, value) in row.extrema() {
        if let Some(value) = value {
            metrics.push(Metric::said_text(label, t!("common.bytes.kib", n = format::digits(value.into()))));
        }
    }
    if row.last_grant_kibibytes.is_some() || row.last_used_kibibytes.is_some() {
        explanation.push(message!("view.statement_grants.entry.last"));
    }
    let title = match &row.statement {
        DefinitionPayload::Available { text, .. } => {
            let prefix = culprit_model::sql::scanner::template_prefix(
                text,
                culprit_mssql_portable::PROFILE.grammar(),
                STATEMENT_TITLE_CHARACTERS,
            );
            let statement = if prefix.len() < text.len() { format!("{prefix}…") } else { prefix.to_owned() };
            message!("view.statement_grants.entry.named", statement = statement)
        }
        DefinitionPayload::Unavailable { .. } => message!("view.statement_grants.entry.unknown"),
    };
    GrantWords {
        title,
        explanation: Message::paragraph(explanation),
        metrics,
        investigation: message!("check.memory_grant.fix"),
        verify: message!("check.memory_grant.verify"),
    }
}

culprit_check_kit::diagnose!(MemoryGrantDiagnosis<'_>);

#[cfg(test)]
mod tests;
