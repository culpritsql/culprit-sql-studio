use crate::capture_fixtures::mssql_test_ext::PageWaitObservation;
use culprit_core::telemetry::*;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::plan::digest;
use culprit_mssql::publication_references::page_target_context as project;
use culprit_mssql::publication_references::restore_page_target as restore;
use culprit_mssql::request_work::page_waits::PageTargetScope;
use culprit_protocol::{CollectionTarget, SourcePartition};
use serde_json::{Value, json};

fn evidence() -> (CollectionDescription, Value, PageWaitObservation) {
    let (source, records) = crate::capture_fixtures::page_waits::shared_page_wait_evidence_cases().remove(0);
    let TelemetryRecord::Operational(culprit_core::Observation {
        body:
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::PageWait(original),
            )),
        ..
    }) = records.into_iter().next().unwrap()
    else {
        panic!()
    };
    let mut details = serde_json::to_value(original.as_ref()).unwrap();
    let PageTargetScope::SharedResource { context } = &original.target.as_ref().unwrap().scope else { panic!() };
    *details.pointer_mut("/target/scope/context").unwrap() = project(context).unwrap();
    (source, details, *original)
}

#[test]
fn opaque_projection_roundtrips_only_through_the_authenticated_source_without_losing_native_clocks_or_role() {
    let (source, mut details, original) = evidence();
    let public = serde_json::to_string(&details).unwrap();
    assert!(!public.contains("private-tempdb-machine-canary"));
    assert!(!public.contains("private-tempdb-instance-canary"));
    let PageTargetScope::SharedResource { context } = &original.target.as_ref().unwrap().scope else { panic!() };
    assert_eq!(details.pointer("/target/scope/context/observed_from").unwrap(), &json!(context.observed_from));
    assert_eq!(details.pointer("/target/scope/context/observed_until").unwrap(), &json!(context.observed_until));
    assert_eq!(details.pointer("/target/scope/context/database_writable").unwrap(), &json!(context.database_writable));
    restore(&mut details, &source).unwrap();
    assert_eq!(serde_json::from_value::<PageWaitObservation>(details).unwrap(), original);
}

#[test]
fn wrong_owner_epoch_capture_bounds_and_private_context_injection_fail_before_native_row_reconstruction() {
    for (path, value) in [
        ("/target/scope/context/target", json!({"key":digest(b"another owner")})),
        ("/target/scope/context/partition", json!({"key":digest(b"another epoch")})),
        ("/target/scope/context/target", json!({"key":"a","native":"unverified owner"})),
        ("/target/scope/context/observed_from", json!("2019-01-01T12:00:00Z")),
        ("/target/scope/context/observed_until", json!("2021-01-01T12:00:00Z")),
        ("/target/scope/context/database_writable", json!({"invalid":true})),
    ] {
        let (source, mut details, _) = evidence();
        *details.pointer_mut(path).unwrap() = value;
        assert_eq!(
            restore(&mut details, &source).unwrap_err().detail,
            Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)),
            "{path}"
        );
    }
}

#[test]
fn a_different_manifest_source_cannot_supply_the_missing_private_member_or_native_epoch() {
    for change in ["owner", "epoch", "unknown-owner"] {
        let (mut source, mut details, _) = evidence();
        match change {
            "owner" => {
                let CollectionTarget::Shared(resource) = &mut source.target else { panic!() };
                resource.native.id = "another-instance".into();
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut source.partition else { panic!() };
                *epoch = Some("another-process".into());
            }
            "unknown-owner" => {
                source.partition =
                    SourcePartition::InstanceLocal { member: None, epoch: Some("native-tempdb-process-epoch".into()) }
            }
            _ => unreachable!(),
        }
        assert_eq!(
            restore(&mut details, &source).unwrap_err().detail,
            Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Integrity)),
            "{change}"
        );
    }
}
