//! Check cases bound to the measured incident, statement and supporting observations.

use crate::ClickhouseCheck;
use std::sync::{Arc, LazyLock};

use culprit_check_kit::first_few;
use culprit_check_kit::{
    Applicability, Check, CheckDecl, Contributed, Decision, Diagnosis, Evidence as CheckEvidence, ImpactEvidence, Scan,
    ScoreBasis, Verdict, Wording, Words, evidence::requirements::Requirement, severity_score,
};
use culprit_model::{
    EngineId, Fix, Result, SectionProvenance, Severity,
    finding::{
        Actionability, CatalogObjectRef, Category, Confidence, DashboardSignalSlot, FindingFacts, QueryPart, QueryRef,
        Subject, SubjectKind,
    },
    i18n::Message,
    workload::{Workload, family::FamilyBasis},
};

use crate::evidence::{ClickHouseIncident, ClickHouseObservation, ClickHousePartsMinute, ClickHouseReplicationTask};

static OWNERS: &[EngineId] = &[culprit_clickhouse_portable::ID];
pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        ClickhouseCheck::ClickhouseHealth,
        Category::Maintenance,
        crate::who::HEALTH,
        &[Requirement::Additional(crate::evidence::CLICKHOUSE_INCIDENT_SOURCES)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("provider.clickhouse.check"),
            description: culprit_model::t!("provider.clickhouse.check_description"),
        },
    );
    declaration.applicability = Applicability::Engines(OWNERS);
    declaration.dashboard_slot = Some(DashboardSignalSlot::ColumnarHealth);
    declaration
});

pub fn bind<'a>(origin: SectionProvenance, points: Vec<&'a ClickHouseObservation>) -> impl Check + 'a {
    HealthDiagnosis { evidence: Contributed::new(origin, points) }
}

struct HealthDiagnosis<'a> {
    evidence: Contributed<Vec<&'a ClickHouseObservation>>,
}

impl Diagnosis for HealthDiagnosis<'_> {
    type Case<'s> = Case;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let points = scan.contribution(&self.evidence)?;
        Ok(select_cases(scan.base().fields().workload.as_ref(), points).into_iter().map(decision).collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(HealthDiagnosis<'_>);

pub(crate) struct Case {
    point: ClickHouseObservation,
    incident: ClickHouseIncident,
    key: String,
    observations: u64,
    failed_elapsed_ms: u64,
    context: Vec<IncidentContext>,
    resource_points: Option<Arc<[ClickHouseObservation]>>,
    subject: Subject,
    query: Option<QueryRef>,
}

enum IncidentContext {
    Parts(ClickHousePartsMinute),
    Postponement(ClickHouseReplicationTask),
}

pub(crate) fn verdict(case: &Case) -> Verdict {
    let severity = match case.incident {
        ClickHouseIncident::ReplicaReadOnly
        | ClickHouseIncident::ReplicaSessionExpired
        | ClickHouseIncident::DistributedSendBlocked => Severity::High,
        _ => Severity::Medium,
    };
    Verdict {
        severity,
        confidence: Confidence::High,
        actionability: Actionability::OptionalImprovement,
        category: Category::Maintenance,
    }
}

pub(crate) fn select_cases<P, C, V, W>(
    workload: Option<&Workload<P, C, V, W>>,
    points: &[&ClickHouseObservation],
) -> Vec<Case> {
    let resource_points = points
        .iter()
        .copied()
        .filter(|point| {
            matches!(point, ClickHouseObservation::ActivityMinute(_) | ClickHouseObservation::NodeMinute(_))
        })
        .cloned()
        .collect::<Arc<[_]>>();
    super::group_incidents(points.iter().copied())
        .into_iter()
        .map(|case| select_context(case, workload, points, &resource_points))
        .collect()
}
fn select_context<P, C, V, W>(
    group: super::Case<'_>,
    workload: Option<&Workload<P, C, V, W>>,
    points: &[&ClickHouseObservation],
    resource_points: &Arc<[ClickHouseObservation]>,
) -> Case {
    let super::Case { point, incident, key, observations, failed_elapsed_ms } = group;
    let identity = point.identity();
    let label = |key: &str| identity.qualifiers.get(key).map(String::as_str).unwrap_or_default();
    let (kind, subject_name) = match point {
        ClickHouseObservation::Failure(row) => (SubjectKind::Query, row.family.clone()),
        ClickHouseObservation::DistributedRegression(row) => (SubjectKind::Query, row.family.clone()),
        ClickHouseObservation::ExecutionPressure(row) => (SubjectKind::Query, row.family.clone()),
        ClickHouseObservation::ViewEvent(row) => (SubjectKind::Table, row.view_name.clone()),
        _ => (SubjectKind::Table, format!("{}.{}", label("database"), label("table"))),
    };
    let query = if kind == SubjectKind::Query {
        workload
            .and_then(|workload| workload.queries.iter().find(|query| query.query_hash.as_ref() == Some(&subject_name)))
            .map(|query| QueryRef { id: query.id.clone(), plan_node: None, note: None })
    } else {
        None
    };
    let mut context = Vec::new();
    if incident == ClickHouseIncident::PartsLimit {
        let parts = points.iter().copied().filter_map(|other| match other {
            ClickHouseObservation::PartsMinute(row) if point.preceding_parts(row) => {
                Some(IncidentContext::Parts(row.clone()))
            }
            _ => None,
        });
        context.extend(first_few(5, parts));
    }
    if let ClickHouseObservation::Replica(replica) = point
        && let Some(task) = replica.oldest_postponement(points.iter().copied())
    {
        context.push(IncidentContext::Postponement(task.clone()));
    }
    let resource_points = matches!(incident, ClickHouseIncident::MemoryLimit | ClickHouseIncident::Timeout)
        .then(|| Arc::clone(resource_points));
    Case {
        point: point.clone(),
        incident,
        key,
        observations,
        failed_elapsed_ms,
        context,
        resource_points,
        subject: Subject { kind, name: subject_name },
        query,
    }
}

impl Case {
    /// The tables this case is about, so a copy without the scan can still name them.
    fn relations(&self) -> Vec<CatalogObjectRef> {
        let written = match &self.point {
            ClickHouseObservation::ViewEvent(row) => Some(row.view_target.as_str()),
            _ => None,
        };
        let subject = (self.subject.kind == SubjectKind::Table).then_some(self.subject.name.as_str());
        let named = subject.into_iter().chain(written).filter_map(|name| name.split_once('.'));
        named.map(|(schema, table)| CatalogObjectRef::Table { schema: schema.into(), table: table.into() }).collect()
    }
}

pub(crate) fn decision(case: Case) -> Decision<Case> {
    // Compressed counts order repeated captures without letting one noisy source dominate severity.
    let score = severity_score(verdict(&case).severity)
        + (case.observations as f64).log2().min(8.)
        + (case.failed_elapsed_ms as f64 / 1000.).ln_1p().min(8.);
    Decision {
        subject_key: case.key.clone(),
        subject: case.subject.clone(),
        evidence: CheckEvidence {
            impact: ImpactEvidence { score: ScoreBasis::Explicit(score), ..Default::default() },
            queries: case.query.iter().cloned().collect(),
            ..Default::default()
        },
        facts: FindingFacts {
            catalog_refs: case.relations(),
            query_part: case.query.is_some().then(|| match case.incident.is_the_work_of_the_query() {
                true => QueryPart::DidTheWork { basis: FamilyBasis::VerifiedDefinition },
                false => QueryPart::HadTheTrouble,
            }),
            ..Default::default()
        },
        rate_basis: Default::default(),
        tense: Default::default(),
        case,
    }
}

pub(crate) fn words(case: &Case) -> Words {
    let example = case.point.summary_message();
    let says_how_often = matches!(&case.point, ClickHouseObservation::Failure(row) if row.counted.is_some());
    let mut summary = if case.observations > 1 && !says_how_often {
        culprit_model::message!("provider.clickhouse.repeated", example = example, observations = case.observations)
    } else {
        example
    };
    let verify = super::original::verification(&case.point);
    let mut caveats = Vec::new();
    for context in &case.context {
        match context {
            IncidentContext::Parts(row) => caveats.push(row.summary()),
            // The oldest matching task is evidence for this replica. Keep its native identifiers
            // in the recorded message so a shared finding can withhold them independently.
            IncidentContext::Postponement(row) => {
                summary = Message::append_paragraph(summary, row.postponement_message());
            }
        }
    }
    if let Some(points) = &case.resource_points {
        caveats.extend(
            points.iter().filter_map(|point| case.point.resource_context(point)).map(|message| message.render()),
        );
    }
    Words {
        title: case.incident.title().render(),
        summary: summary.render(),
        caveats,
        fix: Some(Fix { summary: case.incident.followup().render(), sql: None, cost: None }),
        verify: vec![verify.render()],
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{
        ClickHouseExecutionPressure, ClickHousePostponement, ClickHousePressureEvent, ClickHouseReplica,
        ClickHouseRequestIdentity,
    };

    #[test]
    fn a_counted_failure_says_how_often_it_happened_only_once() {
        let mut point = crate::test_capture::failed_insert();
        let ClickHouseObservation::Failure(row) = &mut point else { unreachable!() };
        row.counted = Some(crate::evidence::ClickHouseCountedFailures { failures: 7, runs: 12 });
        let cases = select_cases(None::<&Workload>, &[&point]);
        let [case] = cases.as_slice() else { panic!("one group for one failed insert") };
        assert_eq!(case.observations, 7);
        let said = words(case).summary;
        assert!(said.contains("7 of its 12 runs"), "{said}");
        assert_eq!(said, point.summary_message().render());
    }

    #[test]
    fn a_query_that_waited_had_the_trouble_and_one_that_wrote_to_disk_made_it() {
        let part = |event, value, query| {
            let request = ClickHouseRequestIdentity {
                node: "node-a".into(),
                database: "shop".into(),
                query_id: "one".into(),
                started_us: 1_000_000,
                ended_us: 2_000_000,
            };
            let row =
                ClickHouseExecutionPressure { request, family: "42".into(), query_duration_ms: 1000, event, value };
            let mut cases = select_cases(None::<&Workload>, &[&ClickHouseObservation::ExecutionPressure(row)]);
            let mut case = cases.remove(0);
            case.query = query;
            decision(case).facts.query_part
        };
        let query = || Some(QueryRef { id: "42".into(), plan_node: None, note: None });
        let waited = ClickHousePressureEvent::RWLockReadersWaitMilliseconds;
        assert_eq!(part(waited, 1000, query()), Some(QueryPart::HadTheTrouble));
        let worked = QueryPart::DidTheWork { basis: FamilyBasis::VerifiedDefinition };
        assert_eq!(part(ClickHousePressureEvent::ExternalSortCompressedBytes, 64 << 20, query()), Some(worked));
        assert_eq!(part(waited, 1000, None), None, "nobody knows the query");
    }

    #[test]
    fn only_the_oldest_matching_postponement_supplements_the_replica_summary() {
        let replica = ClickHouseObservation::Replica(ClickHouseReplica {
            node: "private-node".into(),
            database: "shop".into(),
            table: "orders".into(),
            replica_name: "private-replica".into(),
            is_readonly: 0,
            is_session_expired: 0,
            queue_size: 4,
            oldest_seconds: 900,
            absolute_delay: 540,
            read_seconds: 0,
            readonly_start_seconds: None,
        });
        for (reason, explanation) in [
            (Some(ClickHousePostponement::MergesPaused), "Merges and mutations are paused."),
            (Some(ClickHousePostponement::Other), "The specific reason is unavailable."),
            (None, "The specific reason is unavailable."),
        ] {
            let task = ClickHouseReplicationTask {
                node: "private-node".into(),
                database: "shop".into(),
                table: "orders".into(),
                replica_name: "private-replica".into(),
                node_name: "private-queue-entry".into(),
                task_type: "PRIVATE_TASK_TYPE".into(),
                num_tries: 0,
                num_postponed: 13,
                created_seconds: 12,
                attempted_seconds: 14,
                has_exception: 0,
                postpone_reason: reason,
            };
            let unrelated = ClickHouseObservation::ReplicationTask(ClickHouseReplicationTask {
                replica_name: "another-replica".into(),
                node_name: "unrelated-entry".into(),
                created_seconds: 11,
                ..task.clone()
            });
            let later = ClickHouseObservation::ReplicationTask(ClickHouseReplicationTask {
                node_name: "later-entry".into(),
                created_seconds: 13,
                ..task.clone()
            });
            let matching = ClickHouseObservation::ReplicationTask(task);
            let cases = select_cases(None::<&Workload>, &[&replica, &unrelated, &later, &matching]);
            let [case] = cases.as_slice() else { panic!("one replica incident") };
            let report = words(case);
            let sentence =
                format!("ClickHouse postponed PRIVATE_TASK_TYPE (private-queue-entry) 13 times. {explanation}");
            assert_eq!(report.summary, format!("{} {sentence}", replica.summary()));
            let original =
                super::super::original::recorded_meaning(&replica, [(4, &unrelated), (5, &matching)]).unwrap();
            let [(place, label)] = original.beside.as_slice() else {
                panic!("only the matching queue entry is evidence")
            };
            assert_eq!(*place, 5);
            assert!(label.contains(explanation), "{label}");
            assert!(label.contains("13 times"), "{label}");
            let mechanism = original.mechanism.unwrap().render();
            for name in ["private-node", "shop.orders", "private-replica"] {
                assert!(mechanism.contains(name), "{mechanism}");
            }
            assert!(original.verify.render().contains("private-node"), "{}", original.verify.render());
            assert!(report.caveats.is_empty());
            let mut summary = culprit_model::i18n::recipe(|| words(case).summary);
            assert_eq!(summary.render(), report.summary);
            culprit_model::redact::redact_recorded_message(&mut summary, &str::to_owned);
            assert_eq!(summary.render(), report.summary);
        }
    }
}
