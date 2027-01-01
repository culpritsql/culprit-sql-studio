use culprit_core::telemetry::publication::project_record;
use culprit_core::telemetry::*;
use culprit_model::native_counters::NativeCounterSet;
use culprit_mssql::publication_references::restore_database_counter as restore;
use culprit_protocol::SourcePartition;
use serde_json::{Value, json};
fn evidence() -> (CollectionDescription, Value, NativeCounterSet) {
    let (source, records) =
        crate::capture_fixtures::performance_counters::database::database_performance_counter_evidence(
            crate::capture_fixtures::performance_counters::database::DatabasePerformanceCounterCase::Exact,
        );
    let TelemetryRecord::Operational(culprit_core::Observation {
        body: culprit_core::ObservationBody::CounterSet(set),
        ..
    }) = &records[0]
    else {
        panic!()
    };
    let input = project_record(&records[0], &source).unwrap();
    (source, input.get("Details").unwrap().clone(), *set.clone())
}
#[test]
fn projection_keeps_original_values_and_clocks_but_only_an_opaque_database_reference() {
    let (source, mut details, original) = evidence();
    let public = serde_json::to_string(&details).unwrap();
    for private in [
        "private-database-guid-canary",
        "private-fork-guid-canary",
        "private-file-guid-canary",
        "private-process-canary",
    ] {
        assert!(!public.contains(private));
    }
    assert_eq!(details["identity"], json!({"key":original.identity.key().unwrap()}));
    assert_eq!(details["counters"][0]["value"]["value"], "9007199254740993");
    restore(&mut details, &source).unwrap();
    assert_eq!(serde_json::from_value::<NativeCounterSet>(details).unwrap(), original);
}
#[test]
fn foreign_epoch_native_proof_or_public_identity_injection_cannot_restore_original_database_counters() {
    for cause in ["epoch", "proof", "injection", "generic"] {
        let (mut source, mut details, original) = evidence();
        match cause {
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition else { panic!() };
                *epoch = Some("foreign".into());
            }
            "proof" => {
                let SourceObservation::Snapshot {
                    header: None,
                    scope:
                        Some(culprit_core::facts::EngineFact::Mssql(
                            crate::capture_fixtures::MssqlFact::DatabasePerformanceCountersScope {
                                native_database,
                                ..
                            },
                        )),
                    ..
                } = &mut source.observation
                else {
                    panic!()
                };
                native_database.qualifiers.insert("database_guid".into(), "foreign".into());
                let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition else { panic!() };
                *epoch = Some(native_database.key().unwrap());
            }
            "injection" => details["identity"] = serde_json::to_value(original.identity).unwrap(),
            "generic" => {
                source.observation = SourceObservation::plain_snapshot(source.observation.snapshot().unwrap().clone())
            }
            _ => unreachable!(),
        }
        assert!(restore(&mut details, &source).is_err(), "{cause}");
    }
}

/// The counters of a replica come back as what they are, and the capture still says that nobody could write there.
#[test]
fn the_counters_of_a_database_that_can_only_be_read_come_back_too() {
    let (mut source, mut details, original) = evidence();
    let SourceObservation::Snapshot {
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::DatabasePerformanceCountersScope { database_writable, .. },
            )),
        ..
    } = &mut source.observation
    else {
        panic!()
    };
    *database_writable = false;
    restore(&mut details, &source).unwrap();
    assert_eq!(serde_json::from_value::<NativeCounterSet>(details).unwrap(), original);
}
