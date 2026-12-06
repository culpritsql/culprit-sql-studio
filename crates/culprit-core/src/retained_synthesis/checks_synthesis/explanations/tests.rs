use super::{
    DiagnosticEpisode, DiagnosticSignal, IncidentExplanations, NativeProjection, OriginalProjection, TelemetryRecord,
};
use crate::Error;
use crate::evidence::test_support::{self, ReadOnlyFixture};
use crate::retained_synthesis::collected_evidence::window_fixture::{capture_selected, read_selected_fixture};
use crate::telemetry::{
    ActivityCondition, ActivityPolicy, DiagnosticScope, MysqlSessionContext, SessionNativeContext, SourceObservation,
};
use culprit_evidence::analytical::evidence::{EvidenceFamily, EvidenceReadBudget};
use culprit_model::NativeActivityIdentity;

#[tokio::test]
async fn malformed_later_original_precedes_membership_and_any_explanation_builder() {
    let (mut source, rows) = test_support::blocking_evidence_with_backend_context();
    // Use a scheduled Activity frame so the original receipt is independent of request focus.
    source.observation = SourceObservation::plain_activity(source.observation.activity().unwrap().clone());
    let families = &[EvidenceFamily::ActivityObservations];
    let first = capture_selected(source.clone(), rows.clone(), 590, "2020-01-01T12:00:00Z", families).await;
    let first = first.verified_original().unwrap();
    let TelemetryRecord::Activity(actor) = &first.records()[0].row().record else { panic!("expected activity") };
    let episode = DiagnosticEpisode::start(
        DiagnosticScope::from_source(first.source()).unwrap(),
        DiagnosticSignal::Activity {
            key: actor.key.clone(),
            condition: ActivityCondition::LongRunning,
            policy: ActivityPolicy::default(),
        },
        "2020-01-01T12:00:02Z".into(),
        first.reference(0).unwrap(),
    )
    .unwrap();

    let mut malformed = rows;
    let TelemetryRecord::Activity(actor) = &mut malformed[0] else { panic!("expected activity") };
    actor.key.session.generation = "1".into();
    actor.key.request = Some(NativeActivityIdentity { id: "2".into(), generation: "3".into() });
    actor.session_context.as_mut().unwrap().native = Some(Box::new(SessionNativeContext::Mysql(MysqlSessionContext {
        default_database: Some("orders".into()),
        request_schema: None,
        thread_type: None,
        thread_name: None,
    })));
    assert!(actor.is_valid());
    let fixture = ReadOnlyFixture::capture_for_foreign_owner_refusal_at(
        source,
        malformed,
        591,
        "2020-01-01T12:00:01Z",
        "2020-01-01T12:00:02Z",
    )
    .await;
    let later = read_selected_fixture(fixture, families, EvidenceReadBudget::default()).await;
    let later = later.verified_original().unwrap();

    let full = culprit_portable_roster::builtin_roster();
    let excluding = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
    let only_valid: [&dyn OriginalProjection<NativeProjection>; 1] = [&first];
    let admitted = IncidentExplanations::new(&only_valid);
    admitted.for_episode_in(&episode, &full).unwrap();
    assert!(admitted.jobs.get().is_some());
    let excluded = IncidentExplanations::new(&only_valid);
    let refusal = excluded.for_episode_in(&episode, &excluding).err().expect("excluded original");
    let expected = excluding.require(&first.source().target.engine()).unwrap_err();
    assert_eq!(serde_json::to_value(refusal).unwrap(), serde_json::to_value(expected).unwrap());
    assert!(excluded.jobs.get().is_none());

    for order in [[&first, &later], [&later, &first]] {
        let originals: [&dyn OriginalProjection<NativeProjection>; 2] =
            order.map(|original| original as &dyn OriginalProjection<NativeProjection>);
        for roster in [&full, &excluding] {
            let explanations = IncidentExplanations::new(&originals);
            let error = explanations.for_episode_in(&episode, roster).err().expect("invalid typed session owner");
            let expected = crate::Error::from(crate::EngineRefusal::InvalidSource);
            assert_eq!(serde_json::to_value(error).unwrap(), serde_json::to_value(expected).unwrap());
            assert!(explanations.jobs.get().is_none());
        }
    }
}
