use super::{DiagnosticEpisode, IncidentReferences, NativeProjection, explanations::IncidentExplanations};
use crate::evidence::EvidenceCapture;
use crate::retained_synthesis::checks_synthesis::queries;
use crate::telemetry::{
    CollectionDescription, DiagnosticOriginalRow, RuntimeMeasurement, SourceObservation, TelemetryRecord,
    observe_diagnostic_original, read_context,
};
use crate::test_support::captures::{self, ReadOnlyFixture};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::{
    Counter, NativeIdentity, NativePlanIdentity, NativeQueryIdentity, SourceContinuity, TelemetryInterval,
    plan::{
        DefinitionPayload,
        PayloadUnavailable::{self, NotCollected, NotInTime},
    },
    runtime_measurement::{NativeDefinitionReference, NativeMeasurementKey, StatementReferences},
    workload::StatementOrigin,
};
use culprit_protocol::{
    CollectionTarget, QueryHistoryDescription, QueryHistoryPopulationBinding, SourcePartition,
    derived_diagnosis::participants::{DerivedParticipant, DerivedParticipants},
    query_definitions::{NativeDefinitionIdentity, PlanDefinition, QueryDefinition},
};

const TEXT: &str = "UPDATE shop.orders SET state = ? WHERE id = ?";

fn text() -> DefinitionPayload {
    DefinitionPayload::from_redacted_text(TEXT.into())
}

fn missing(reason: PayloadUnavailable) -> DefinitionPayload {
    DefinitionPayload::Unavailable { reason }
}

/// One capture of the same hour of Query Store, in which one plan failed.
async fn capture(sequence: u64, sql: DefinitionPayload, plan_compiled_at: &str) -> EvidenceCapture {
    let mut owner = read_context();
    let CollectionTarget::Database(database) = &mut owner.target else { panic!("a database") };
    database.incarnation = Some("shop-incarnation".into());
    let source = CollectionDescription {
        target: owner.target.clone(),
        partition: SourcePartition::Target,
        source: crate::source_id::QUERY_STORE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::QueryHistory(QueryHistoryDescription {
            interval: TelemetryInterval {
                native_id: "8".into(),
                from: "2020-01-01T11:00:00Z".into(),
                until: "2020-01-01T12:00:00Z".into(),
            },
            acquisition_owner: Some(Box::new(owner)),
            population_catalog: None,
            population_binding: QueryHistoryPopulationBinding::Unknown,
            waits: None,
            dimensions: Default::default(),
            native_properties: Default::default(),
        }),
    };
    let query = NativeQueryIdentity {
        query_id: "3".into(),
        qualifiers: [
            ("context_settings_id".into(), "5".into()),
            ("object_id".into(), "0".into()),
            ("query_hash".into(), "0123456789ABCDEF".into()),
            ("initial_compile_at".into(), "2020-01-01T10:00:00.000000000Z".into()),
        ]
        .into(),
    };
    let plan = NativePlanIdentity {
        plan_id: "7".into(),
        query: query.clone(),
        qualifiers: [("initial_compile_at".into(), plan_compiled_at.into())].into(),
    };
    let query_id = query.definition_id(&source).unwrap();
    let plan_id = plan.definition_id(&source).unwrap();
    let failed = NativeIdentity::new("101").qualified("plan_id", "7").qualified("execution_type", "4");
    let cohort = NativeIdentity::new("query-store-execution-population").qualified("execution_type", "4");
    let references = StatementReferences {
        query: Some(NativeDefinitionReference { native: query.native(), definition_id: Some(query_id.clone()) }),
        plan: Some(NativeDefinitionReference { native: plan.native(), definition_id: Some(plan_id.clone()) }),
    };
    let rows = vec![
        TelemetryRecord::QueryDefinition(QueryDefinition {
            id: query_id.clone(),
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            identity: query,
            variant_family: None,
            context: Default::default(),
            context_available: true,
            source_text_bytes: None,
            sql,
        }),
        TelemetryRecord::PlanDefinition(PlanDefinition {
            id: plan_id,
            identity: plan,
            query_definition_id: Some(query_id),
            engine_version: None,
            native_properties: Default::default(),
            source_text_bytes: None,
            plan: missing(NotCollected),
        }),
        TelemetryRecord::QueryRuntime(RuntimeMeasurement {
            key: NativeMeasurementKey { native: failed, references, cohort: Some(cohort) },
            executions: Counter::new(2),
            metrics: vec![],
            page_server_reads: None,
            first_execution_at: None,
            last_execution_at: None,
        }),
    ];
    let families = [EvidenceFamily::QueryDefinitions, EvidenceFamily::PlanDefinitions, EvidenceFamily::QueryRuntime];
    ReadOnlyFixture::capture_selected(source, rows, sequence, "2020-01-01T12:00:00Z", &families).await
}

const COMPILED: &str = "2020-01-01T10:00:01.000000000Z";

async fn hour(sequence: u64, sql: DefinitionPayload) -> EvidenceCapture {
    capture(sequence, sql, COMPILED).await
}

/// The incident as the collector saves it after each capture of the hour, the oldest first.
fn versions(captures: &[&NativeProjection<'_>]) -> Vec<DiagnosticEpisode> {
    let mut checkpoint = None;
    let mut versions = Vec::<DiagnosticEpisode>::new();
    for original in captures {
        let failed = failure(original);
        let reference = original.reference(failed).unwrap();
        let row = DiagnosticOriginalRow { reference: &reference, record: &original.records()[failed].row().record };
        // The checkpoint keeps an incident while a question about it is open. Later it comes from the saved revisions.
        let settled: Vec<_> =
            versions.last().filter(|episode| !episode.retained_in_checkpoint()).cloned().into_iter().collect();
        let update = observe_diagnostic_original(
            original.source(),
            original.original(),
            &[row],
            checkpoint.as_ref(),
            &settled,
            "2020-01-01T12:00:02Z",
        )
        .unwrap();
        let [revision] = update.revisions.as_slice() else { panic!("one incident") };
        versions.push(revision.episode.clone());
        checkpoint = Some(update.checkpoint);
    }
    versions
}

fn failure(original: &NativeProjection<'_>) -> usize {
    let mut rows = original.records().iter();
    rows.position(|row| matches!(row.row().record, TelemetryRecord::QueryRuntime(_))).unwrap()
}

/// The SQL of the affected statement, and whether it comes from this capture.
fn shown(
    local: &[&NativeProjection<'_>],
    episode: &DiagnosticEpisode,
    from: &NativeProjection<'_>,
) -> DefinitionPayload {
    let failed = measured(local, episode).expect("one failed statement");
    assert!(DerivedParticipants::default().add(failed.clone()).is_ok());
    assert_eq!(failed.evidence[0], from.reference(failure(from)).unwrap());
    let [failed] = failed.statements.as_slice() else { panic!("one statement") };
    failed.statement().sql.clone()
}

fn measured(local: &[&NativeProjection<'_>], episode: &DiagnosticEpisode) -> Option<DerivedParticipant> {
    queries::of_incident(&IncidentReferences::new(local), episode).unwrap()
}

#[tokio::test]
async fn the_statement_is_not_lost_in_later_versions_when_the_first_capture_of_the_hour_has_left() {
    let captures = [hour(1, text()).await, hour(2, text()).await, hour(3, text()).await];
    let [first, second, third] = captures.each_ref().map(|capture| capture.verified_original().unwrap());
    let versions = versions(&[&first, &second, &third]);
    assert!(versions.iter().all(|version| version.id == versions[0].id && version.first == versions[0].first));
    assert_eq!(shown(&[&first], &versions[0], &first), text());
    assert_eq!(shown(&[&second], &versions[1], &second), text());
    assert_eq!(shown(&[&third], &versions[2], &third), text());
    // Nothing is left of the hour, so nothing can be said.
    assert!(measured(&[], &versions[2]).is_none());
}

#[tokio::test]
async fn a_text_that_was_read_after_the_first_capture_of_the_hour_is_shown_from_the_next_version_on() {
    let captures = [hour(1, missing(NotCollected)).await, hour(2, text()).await, hour(3, text()).await];
    let [first, second, third] = captures.each_ref().map(|capture| capture.verified_original().unwrap());
    let versions = versions(&[&first, &second, &third]);
    assert_eq!(shown(&[&first], &versions[0], &first), missing(NotCollected));
    // Whether the first capture is still here makes no difference.
    assert_eq!(shown(&[&first, &second], &versions[1], &second), text());
    assert_eq!(shown(&[&second], &versions[1], &second), text());
    assert_eq!(shown(&[&first, &third], &versions[2], &third), text());
}

#[tokio::test]
async fn a_newer_capture_without_the_text_does_not_hide_the_one_that_has_it() {
    let captures = [hour(1, text()).await, hour(2, missing(NotInTime)).await];
    let [first, second] = captures.each_ref().map(|capture| capture.verified_original().unwrap());
    let versions = versions(&[&first, &second]);
    assert_eq!(shown(&[&first, &second], &versions[1], &first), text());
    assert_eq!(shown(&[&second], &versions[1], &second), missing(NotInTime));
}

#[tokio::test]
async fn while_no_capture_has_the_text_the_newest_reason_is_shown() {
    let captures = [hour(1, missing(NotCollected)).await, hour(2, missing(NotInTime)).await];
    let [first, second] = captures.each_ref().map(|capture| capture.verified_original().unwrap());
    let versions = versions(&[&first, &second]);
    assert_eq!(shown(&[&first, &second], &versions[1], &second), missing(NotInTime));
}

/// Query Store can give the same plan ID to another plan. The runtime row's own key looks the same then.
#[tokio::test]
async fn the_same_plan_id_with_another_compilation_never_supplies_the_statement() {
    let first = hour(1, missing(NotCollected)).await;
    let other = capture(2, text(), "2020-01-01T10:30:00.000000000Z").await;
    let (first, other) = (first.verified_original().unwrap(), other.verified_original().unwrap());
    let mut episode = versions(&[&first]).remove(0);
    episode.latest = other.reference(failure(&other)).unwrap();
    assert_eq!(episode.latest.native_key, episode.first.native_key);
    assert_eq!(shown(&[&first, &other], &episode, &first), missing(NotCollected));
    assert!(measured(&[&other], &episode).is_none());
}

/// A request can go on to its next statement. What it runs later isn't what it ran when the incident began.
#[tokio::test]
async fn a_later_poll_of_the_same_request_never_supplies_the_statement() {
    use culprit_protocol::{ActivityCondition, collector_fleet::ActivityPolicy};
    let poll = |sequence, at| async move {
        let (mut source, rows) = captures::blocking_context();
        source.observation = SourceObservation::plain_activity(source.observation.activity().unwrap().clone());
        ReadOnlyFixture::capture_selected(source, rows, sequence, at, &[EvidenceFamily::ActivityObservations]).await
    };
    let captures = [poll(1, "2020-01-01T12:00:01Z").await, poll(2, "2020-01-01T12:00:03Z").await];
    let [first, later] = captures.each_ref().map(|capture| capture.verified_original().unwrap());
    let TelemetryRecord::Activity(actor) = &first.records()[0].row().record else { panic!("a request") };
    let mut episode = DiagnosticEpisode::start(
        first.source().diagnostic_scope().unwrap(),
        crate::telemetry::DiagnosticSignal::Activity {
            key: actor.key.clone(),
            condition: ActivityCondition::LongRunning,
            policy: ActivityPolicy::default(),
        },
        culprit_model::UtcInstant::parse("2020-01-01T12:00:02Z").unwrap(),
        first.reference(0).unwrap(),
    )
    .unwrap();
    episode.latest = later.reference(0).unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let taking_part = |local: &[&NativeProjection<'_>]| {
        IncidentExplanations::new(local).for_episode_in(&episode, &roster).unwrap().explanation.participants
    };
    let both = taking_part(&[&first, &later]);
    assert!(!both.is_empty() && both.evidence().all(|receipt| receipt.capture == episode.first.capture));
    assert!(taking_part(&[&later]).is_empty());
}
