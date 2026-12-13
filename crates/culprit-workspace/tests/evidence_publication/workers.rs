use culprit_core::telemetry::*;
use serde_json::json;
#[test]
fn public_recovery_context_keeps_values_without_copying_private_request_or_source_authority() {
    use culprit_workspace::capture_fixtures::readable_secondary_recovery::ReadableSecondaryCase as Case;
    use culprit_workspace::capture_fixtures::readable_secondary_recovery::readable_secondary_evidence;
    for case in [Case::PostgresRelation, Case::MssqlRedo] {
        let (source, records) = readable_secondary_evidence(case);
        let original = serde_json::to_value(&records[0]).unwrap();
        let mut prepared = json!({"record":records[0]});
        culprit_core::telemetry::publication::prepare(&mut prepared, &records[0], &source.target).unwrap();
        let details = &prepared["_projection"]["details"];
        assert!(details["context"].get("target").is_none());
        assert!(details["context"].get("partition").is_none());
        assert!(details["focus"].get("original").is_none());
        assert_eq!(details["focus"].as_object().unwrap().len(), 3);
        assert!(
            prepared["_projection"]["payloads"].as_array().unwrap().is_empty(),
            "the withheld private focus cannot leave a dangling public SQL locator"
        );
        assert!(serde_json::from_value::<PostgresReadableSecondaryRecoveryPoint>(details.clone()).is_err());
        assert!(serde_json::from_value::<MssqlReadableSecondaryRecoveryPoint>(details.clone()).is_err());
        assert_eq!(serde_json::to_value(&records[0]).unwrap(), original, "curation does not mutate native receipts");
    }
}
#[test]
fn public_worker_details_retain_values_and_clocks_without_native_target_member_or_authority() {
    for shared in [false, true] {
        let (source, records) =
            culprit_workspace::capture_fixtures::worker_starvation::worker_starvation_evidence(shared);
        let TelemetryRecord::Operational(culprit_core::Observation {
            body:
                culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                    culprit_core::facts::MssqlFact::MssqlWorkerStarvation(point),
                )),
            ..
        }) = &records[0]
        else {
            panic!()
        };
        let original = point.as_ref().clone();
        let mut prepared = json!({"record":records[0]});
        culprit_core::telemetry::publication::prepare(&mut prepared, &records[0], &source.target).unwrap();
        let projected = prepared["_projection"]["details"].clone();
        assert!(projected["context"].get("target").is_none());
        assert!(projected["context"].get("partition").is_none());
        assert_eq!(projected["worker_scope"].as_object().unwrap().len(), 1);
        assert_eq!(projected["threadpool_waits"][0]["elapsed_ms"], "9007199254740993");
        assert_eq!(projected["context"]["observed_from"], original.context.observed_from);
        assert!(
            projected["requests"][0]["observation"]["statement"].get("text").is_none(),
            "privacy curation preserves existing payload preview preparation"
        );
        assert!(
            serde_json::from_value::<MssqlWorkerStarvationPoint>(projected).is_err(),
            "public locators are not native authority"
        );
        assert_eq!(point.as_ref(), &original);
        assert!(culprit_core::telemetry::worker_point_fits_source(point, &source));
    }
}
