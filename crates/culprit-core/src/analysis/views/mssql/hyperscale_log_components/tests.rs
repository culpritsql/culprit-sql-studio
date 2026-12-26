use crate::telemetry::{
    CollectionDescription, HyperscaleLogComponentRead, NativeDataset, SnapshotDataset, SourceObservation,
    StateSnapshotDescription,
};
use culprit_evidence::original_projection::state::reports::SnapshotEvidence;
use culprit_model::{Counter, GenericSection, SectionCell, SectionStatus, t};
use culprit_model::{coverage::StateSourceCoverage, time::SourceContinuity};
use culprit_mssql::resources::hyperscale_log_components::{HYPERSCALE_LOG_COMPONENTS_SOURCE, HyperscaleLogComponent};
use culprit_mssql_portable::capture::{LabelledSection, MssqlDataset};
use culprit_protocol::SourcePartition;
mod captured;
fn read() -> HyperscaleLogComponentRead {
    let point: HyperscaleLogComponent = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/retained/hyperscale_log_component.json"
    )))
    .unwrap();
    let mut database = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::MSSQL,
        "app",
        "fixture.invalid",
        1433,
        None,
    );
    database.incarnation = Some(point.database_incarnation.clone());
    let row = crate::Observation::sample(
        HYPERSCALE_LOG_COMPONENTS_SOURCE,
        point.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::HyperscaleLogComponent(Box::new(point)),
        )),
    );
    let source = CollectionDescription {
        target: database.into(),
        partition: SourcePartition::Target,
        source: HYPERSCALE_LOG_COMPONENTS_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::HyperscaleLogComponents)),
            observed_from: "2026-11-18T12:00:00.000000001Z".into(),
            observed_until: "2026-11-18T12:00:00.000000009Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::observed(HYPERSCALE_LOG_COMPONENTS_SOURCE.into(), 1, false)],
        }),
    };
    HyperscaleLogComponentRead::from_source(&source, vec![row], true).unwrap()
}
fn explain(read: &HyperscaleLogComponentRead) -> culprit_model::Result<GenericSection> {
    crate::analysis::labelled::explain_recorded(
        LabelledSection::HyperscaleLogComponents,
        SnapshotEvidence {
            source: &read.description,
            observations: &read.observations.iter().collect::<Vec<_>>(),
            read_complete: read.read_complete,
        },
    )
}
fn shown(report: &GenericSection, key: &str) -> String {
    report.body.entries[0].value(key).unwrap().shown()
}
fn source_rows(rows: u64) -> SectionCell {
    Counter::new(rows).into()
}
#[test]
fn large_native_values_zero_and_report_clock_are_not_rounded_or_converted_to_acquisition_time() {
    let read = read();
    let report = explain(&read).unwrap();
    let value = |value: &str| culprit_model::format::digits(value.to_owned());
    assert_eq!(
        shown(&report, "current_max_log_rate_bps"),
        t!("view.hyperscale_log_components.rate", value = value("9007199254740993"))
    );
    assert_eq!(
        report.value("configured_max_log_rate_bps").unwrap().shown(),
        t!("view.hyperscale_log_components.rate", value = value("9007199254740995"))
    );
    assert_eq!(shown(&report, "catchup_rate_bps"), t!("view.hyperscale_log_components.rate", value = "0"));
    assert_eq!(
        shown(&report, "catchup_distance_bytes"),
        t!("view.hyperscale_log_components.bytes", value = value("9223372036854775807"))
    );
    assert_eq!(
        report.body.entries[0].value("last_reported_time_without_offset"),
        Some(&SectionCell::LocalTime { at: "2026-11-18T12:00:00.003".into() })
    );
    assert_eq!(report.value("observed_from").unwrap().shown(), "2026-11-18T12:00:00.000000001Z");
    assert_eq!(report.value("observed_until").unwrap().shown(), "2026-11-18T12:00:00.000000009Z");
    let limits = report.header.limitations.iter().map(ToString::to_string).collect::<Vec<_>>();
    assert!(limits.contains(&t!("view.hyperscale_log_components.limit.role")));
    assert_eq!(report.header.observed_rows, Some(1));
}
#[test]
fn warehouse_body_gap_and_native_failure_are_independent_and_never_healthy_empty() {
    let mut read = read();
    read.read_complete = false;
    read.observations.clear();
    let report = explain(&read).unwrap();
    assert_eq!(report.value("source_rows"), Some(&source_rows(1)));
    assert_eq!(report.header.observed_rows, Some(0));
    assert_eq!(report.header.status, SectionStatus::Partial);
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut read.description.observation
    else {
        panic!()
    };
    header.records = 0;
    header.sources[0] = StateSourceCoverage::unavailable(
        HYPERSCALE_LOG_COMPONENTS_SOURCE.into(),
        culprit_model::error::ErrorCode::PermissionDenied,
        None,
    );
    let report = explain(&read).unwrap();
    assert_eq!(report.header.status, SectionStatus::Unavailable);
    assert_eq!(report.header.unavailable_reasons.len(), 1);
    assert!(report.body.entries.is_empty());
}
#[test]
fn invalid_component_tail_and_duplicate_ids_cannot_hide_behind_presentation_limit_or_roles() {
    let mut read = read();
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut read.description.observation
    else {
        panic!()
    };
    header.records = 257;
    header.sources[0].records = 257;
    let original = read.observations[0].clone();
    read.observations = (0..257)
        .map(|index| {
            let mut row = original.clone();
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::HyperscaleLogComponent(point),
            )) = &mut row.body
            else {
                panic!()
            };
            point.component_id = format!("{index:08x}-2222-3333-4444-555555555555");
            row.key = point.key().unwrap();
            row
        })
        .collect();
    let report = explain(&read).unwrap();
    assert_eq!(report.body.entries.len(), 256);
    assert_eq!(report.value("source_rows"), Some(&source_rows(257)));
    assert_eq!(report.header.observed_rows, Some(257));
    assert_eq!(
        report.header.limitations.last().unwrap().to_string(),
        t!("view.hyperscale_log_components.limit.presentation")
    );
    read.observations[256] = read.observations[0].clone();
    assert!(explain(&read).is_err());
}
#[test]
fn unknown_native_role_and_null_metadata_remain_visible_without_role_or_cause_invention() {
    let mut read = read();
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
        crate::facts::MssqlFact::HyperscaleLogComponent(point),
    )) = &mut read.observations[0].body
    else {
        panic!()
    };
    point.role = 255;
    point.role_desc = None;
    point.replica_id = None;
    point.last_reported_time_without_offset = None;
    let report = explain(&read).unwrap();
    assert_eq!(report.body.entries[0].value("role"), Some(&SectionCell::Code { code: Counter::new(255) }));
    for key in ["replica_id", "role_desc", "last_reported_time_without_offset"] {
        assert_eq!(report.body.entries[0].value(key), Some(&SectionCell::Missing), "{key}");
    }
    assert_eq!(report.body.entries[0].title.to_string(), t!("view.hyperscale_log_components.role.unrecognized"));
}
