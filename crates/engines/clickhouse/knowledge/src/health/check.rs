//! Check cases bound to the measured incident, statement and supporting observations.

use std::sync::{Arc, LazyLock};

use culprit_check_kit::{
    Applicability, Check, CheckDecl, Contributed, Decision, Diagnosis, Evidence as CheckEvidence, ImpactEvidence, Scan,
    ScoreBasis, Verdict, Wording, Words, evidence::requirements::Requirement, severity_score,
};
use culprit_model::{
    CheckId, EngineId, Fix, Result, SectionProvenance, Severity,
    finding::{
        Actionability, CatalogObjectRef, Category, Confidence, DashboardSignalSlot, FindingFacts, QueryRef, Subject,
        SubjectKind,
    },
    i18n::{Message, MessageValue},
    workload::Workload,
};

use crate::evidence::{ClickHouseIncident, ClickHouseObservation, ClickHousePartsMinute, ClickHouseReplicationTask};

static OWNERS: &[EngineId] = &[culprit_clickhouse_portable::ID];
pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        CheckId::parse("clickhouse-health").expect("a valid check id"),
        Category::Maintenance,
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
    observations: usize,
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
        context.extend(
            points
                .iter()
                .copied()
                .filter_map(|other| match other {
                    ClickHouseObservation::PartsMinute(row) if point.preceding_parts(row) => {
                        Some(IncidentContext::Parts(row.clone()))
                    }
                    _ => None,
                })
                .take(5),
        );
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
        facts: FindingFacts { catalog_refs: case.relations(), ..Default::default() },
        rate_basis: Default::default(),
        tense: Default::default(),
        case,
    }
}

pub(crate) fn words(case: &Case) -> Words {
    let example = case.point.summary_message();
    let mut summary = if case.observations > 1 {
        culprit_model::message!(
            "provider.clickhouse.repeated",
            example = example,
            observations = MessageValue::Count(case.observations as f64)
        )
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
    use crate::evidence::{ClickHousePostponement, ClickHouseReplica};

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
                super::super::original::explain_original(&replica, [(4, &unrelated), (5, &matching)]).unwrap();
            let [context] = original.context.as_slice() else { panic!("only the matching queue entry is evidence") };
            assert_eq!(context.position, 5);
            assert!(context.label.contains(explanation), "{}", context.label);
            assert!(context.label.contains("13 times"), "{}", context.label);
            let mechanism = original.words.mechanism.render();
            assert!(mechanism.contains("….orders"), "{mechanism}");
            for marker in ["private-node", "shop", "private-replica", "PRIVATE_TASK_TYPE", "private-queue-entry"] {
                assert!(!context.label.contains(marker), "{}", context.label);
                assert!(!mechanism.contains(marker), "{mechanism}");
                assert!(!original.words.verify.render().contains(marker), "{}", original.words.verify.render());
            }
            assert!(report.caveats.is_empty());
            let mut summary = culprit_model::i18n::recipe(|| words(case).summary);
            assert_eq!(summary.render(), report.summary);
            culprit_model::redact::redact_recorded_message(&mut summary, &str::to_owned);
            let withheld = culprit_model::REDACTED_PLACEHOLDER;
            let expected = report
                .summary
                .replace("PRIVATE_TASK_TYPE", withheld)
                .replace("private-queue-entry", withheld)
                .replace("private-node", withheld)
                .replace("private-replica", withheld);
            assert_eq!(summary.render(), expected);
            let wire = serde_json::to_string(&summary).unwrap();
            assert!(!wire.contains("private-") && !wire.contains("PRIVATE_TASK_TYPE"));
        }
    }
}
