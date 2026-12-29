//! Name the queries that YugabyteDB ended itself: their process crashed or was killed, or they wrote too many temporary
//! files.

use crate::{YugabyteCheck, evidence::ended_query::next_step, scan_sources::TERMINATIONS};
use culprit_check_kit::{
    Applicability, CheckDecl, CheckText, Contributed, Decision, Diagnosis, Evidence, Scan, Tense, Verdict, Wording,
    Words, WorstCases, evidence::requirements::Requirement, workload_finding::number,
};
use culprit_model::{
    EngineOwners, Fix, Result, SectionProvenance, Severity, Unit,
    finding::{
        Actionability, Category, Confidence, FindingFacts, QueryRef, Subject, SubjectKind, VerificationBasis,
        WorkloadDependency,
    },
    format, key, t, wire_name,
    workload::QueryStat,
};
use culprit_yugabyte_portable::reports::{NodeResources, QueryTermination, TerminationHistory, TerminationReason};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

/// Now and then a query runs into this limit, and that is what the limit is for.
const MIN_ENDS_BY_THE_TEMP_FILE_LIMIT: usize = 5;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        YugabyteCheck::TerminatedQueries,
        Category::Queries,
        crate::who::ENDED_QUERY,
        &[Requirement::Source(TERMINATIONS.name)],
        || CheckText {
            title: t!("check.terminated_queries.info.title"),
            description: t!("check.terminated_queries.info.description"),
        },
    );
    declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
    declaration
});

/// A finding is about one query and one reason, so a crash isn't mixed up with a limit.
pub(crate) fn subject_key(reason: TerminationReason, query: Option<&str>) -> String {
    format!("{}:{}", wire_name(&reason), query.unwrap_or("unknown"))
}

#[derive(Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
struct EndedQuery<'a> {
    reason: TerminationReason,
    /// `None` if the server didn't know which query it was.
    query: Option<&'a str>,
    times: usize,
    nodes: BTreeSet<&'a str>,
    last: &'a str,
    last_on: Option<&'a str>,
    memory: Option<MemoryLeft<'a>>,
}

/// The memory that a node had left when somebody looked, which is never the moment of a kill.
#[derive(Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
struct MemoryLeft<'a> {
    node: &'a str,
    read_at: &'a str,
    available: f64,
    total: f64,
}

impl<'a> MemoryLeft<'a> {
    fn of(node: &str, resources: &'a NodeResources) -> Option<Self> {
        let read = resources.nodes.iter().find(|read| read.node == node)?;
        Some(Self {
            node: &read.node,
            read_at: &resources.observed_until,
            available: read.host_memory_available_bytes?,
            total: read.host_memory_total_bytes?,
        })
    }

    /// What was read, and how far from the end of the query. It says nothing about who sent the signal.
    fn words(&self, ended_at: &str) -> Option<String> {
        let node = format::name(self.node);
        let (available, total) = (format::bytes(self.available), format::bytes(self.total));
        if let Some(span) = format::age_between(ended_at, self.read_at) {
            return Some(t!(
                "check.terminated_queries.memory.after",
                span = span,
                node = node,
                available = available,
                total = total
            ));
        }
        let span = format::age_between(self.read_at, ended_at)?;
        Some(t!(
            "check.terminated_queries.memory.before",
            span = span,
            node = node,
            available = available,
            total = total
        ))
    }
}

impl<'a> EndedQuery<'a> {
    fn matters(&self) -> bool {
        match self.reason {
            TerminationReason::Sigkill | TerminationReason::Sigsegv => true,
            TerminationReason::TempFileLimit => self.times >= MIN_ENDS_BY_THE_TEMP_FILE_LIMIT,
            // The server wrote a reason that Culprit doesn't know. The report's list of ended queries has it.
            TerminationReason::Other => false,
        }
    }

    fn severity(&self) -> Severity {
        match self.reason {
            TerminationReason::Sigkill | TerminationReason::Sigsegv => Severity::Medium,
            TerminationReason::TempFileLimit | TerminationReason::Other => Severity::Low,
        }
    }

    /// The scan's own query with this ID, which has its text.
    fn found_in<'s>(&self, scan: &Scan<'s>) -> Option<&'s QueryStat> {
        let id = self.query?;
        scan.application_queries().map(|(_, query)| query).find(|query| query.id == id)
    }
}

fn ended_queries<'a>(events: &'a [QueryTermination], resources: Option<&'a NodeResources>) -> Vec<EndedQuery<'a>> {
    let mut found = BTreeMap::<(String, Option<&str>), EndedQuery<'_>>::new();
    for event in events {
        let query = event.query_id.as_deref();
        let ended = found.entry((wire_name(&event.reason), query)).or_insert_with(|| EndedQuery {
            reason: event.reason,
            query,
            times: 0,
            nodes: BTreeSet::new(),
            last: &event.ended_at,
            last_on: event.node.as_deref(),
            memory: None,
        });
        ended.times += 1;
        ended.nodes.extend(event.node.as_deref());
        if format::epoch_seconds(&event.ended_at) > format::epoch_seconds(ended.last) {
            ended.last = &event.ended_at;
            ended.last_on = event.node.as_deref();
        }
    }
    let mut found: Vec<_> = found.into_values().filter(EndedQuery::matters).collect();
    for killed in found.iter_mut().filter(|ended| ended.reason == TerminationReason::Sigkill) {
        killed.memory = killed.last_on.zip(resources).and_then(|(node, resources)| MemoryLeft::of(node, resources));
    }
    found.sort_by(|left, right| right.severity().cmp(&left.severity()).then_with(|| right.times.cmp(&left.times)));
    found
}

pub struct TerminatedQueriesDiagnosis<'a>(Contributed<Vec<EndedQuery<'a>>>);

impl<'a> TerminatedQueriesDiagnosis<'a> {
    pub fn bind(
        origin: SectionProvenance,
        history: Option<&'a TerminationHistory>,
        resources: Option<&'a NodeResources>,
    ) -> Self {
        let ended = history.map(|history| ended_queries(&history.events, resources));
        Self(Contributed::new(origin, ended.unwrap_or_default()))
    }
}

pub struct RepeatedEnd<'a, 's> {
    ended: EndedQuery<'a>,
    query: Option<&'s QueryStat>,
}

impl<'a> Diagnosis for TerminatedQueriesDiagnosis<'a> {
    type Case<'s> = RepeatedEnd<'a, 's>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn list(&self, _: &Self::Case<'_>) -> Option<WorstCases> {
        Some(WorstCases::first(5))
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let found = scan.contribution(&self.0)?.iter().map(|ended| {
            let query = ended.found_in(scan);
            Decision {
                subject_key: subject_key(ended.reason, ended.query),
                subject: Subject { kind: SubjectKind::Query, name: ended.query.unwrap_or("unknown").into() },
                evidence: Evidence {
                    metrics: vec![number(
                        key!("check.terminated_queries.metric.times"),
                        ended.times as f64,
                        Unit::Count,
                    )],
                    queries: query
                        .map(|query| QueryRef { id: query.id.clone(), plan_node: None, note: None })
                        .into_iter()
                        .collect(),
                    verification_basis: VerificationBasis::CounterChange,
                    ..Default::default()
                },
                facts: FindingFacts {
                    workload_dependency: Some(WorkloadDependency::Independent),
                    ..Default::default()
                },
                tense: Tense::Historical,
                rate_basis: Default::default(),
                case: RepeatedEnd { ended: ended.clone(), query },
            }
        });
        Ok(found.collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: Category::Queries,
            severity: case.ended.severity(),
            confidence: Confidence::High,
            actionability: Actionability::Information,
        }
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        let RepeatedEnd { ended, query } = case;
        let named = match (query, ended.query) {
            (Some(query), _) => wording.query_handle_of(query).leading_words(),
            (None, Some(id)) => t!("check.terminated_queries.by_id", id = format::name(id)),
            (None, None) => t!("check.terminated_queries.unknown"),
        };
        let nodes = ended.nodes.iter().map(|node| format::name(node)).collect::<Vec<_>>();
        let nodes = if nodes.is_empty() { t!("check.terminated_queries.node_unknown") } else { format::list(&nodes) };
        let (n, count) = (ended.times, format::count(ended.times as f64));
        let last = format::moment(ended.last);
        let (title, mut summary) = match ended.reason {
            TerminationReason::Sigsegv => (
                t!("check.terminated_queries.title.crash", query = named),
                t!("check.terminated_queries.summary.crash", n = n, count = count, nodes = nodes, last = last),
            ),
            TerminationReason::Sigkill => (
                t!("check.terminated_queries.title.kill", query = named),
                t!("check.terminated_queries.summary.kill", n = n, count = count, nodes = nodes, last = last),
            ),
            TerminationReason::TempFileLimit | TerminationReason::Other => (
                t!("check.terminated_queries.title.temp", query = named),
                t!("check.terminated_queries.summary.temp", n = n, count = count, nodes = nodes, last = last),
            ),
        };
        if let Some(memory) = ended.memory.as_ref().and_then(|memory| memory.words(ended.last)) {
            summary.push(' ');
            summary.push_str(&memory);
        }
        Words {
            title,
            summary,
            fix: Some(Fix { summary: next_step(ended.reason).render(), sql: None, cost: None }),
            verify: vec![t!("incident.native.ysql.verify")],
            caveats: vec![t!("check.terminated_queries.limit.user"), t!("check.terminated_queries.limit.buffer")],
            impact_label_key: key!("check.terminated_queries.impact").into(),
            impact_label: t!("check.terminated_queries.impact"),
            metric_labels: vec![t!("check.terminated_queries.metric.times")],
            ..Default::default()
        }
    }
}

culprit_check_kit::diagnose!(TerminatedQueriesDiagnosis<'_>);

#[cfg(test)]
mod tests;
