use culprit_core::telemetry::*;
use culprit_pgwire::rows::Row;
pub(crate) const NODE: &str = "0123456789abcdef0123456789abcdef";
pub(crate) const BACKEND: &str = "2026-11-15T08:00:00.000001Z";
pub(crate) const REQUEST: &str = "2026-11-15T09:00:00.000002Z";
pub(crate) const AT: &str = "2026-11-15T10:00:00.000003Z";
pub(crate) fn row(fields: &[(&str, Option<&str>)]) -> Row {
    Row::from_fields(fields.iter().map(|(name, value)| ((*name).into(), value.map(str::to_owned))))
}
pub(crate) fn actor(backend: &str, query: &str) -> Row {
    row(&[
        ("observed_at", Some(AT)),
        ("pid", Some("42")),
        ("backend_type", Some("client backend")),
        ("backend_start", Some(backend)),
        ("query_start", Some(query)),
        ("database_oid", Some("16384")),
        ("database", Some("shop")),
        ("state", Some("active")),
        ("elapsed_ms", Some("2000")),
    ])
}
pub(crate) fn original_source() -> CollectionDescription {
    CollectionDescription {
        target: culprit_core::DatabaseIdentity::server(
            culprit_core::engine_ids::YUGABYTE,
            "shop",
            "fixture.invalid",
            9,
            None,
        )
        .into(),
        partition: SourcePartition::Target,
        source: format!("ysql-activity-{NODE}"),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            epoch: Some("original-ysql-epoch".into()),
            database_writable: None,
            observed_from: "2026-11-15T09:59:59Z".into(),
            observed_until: "2026-11-15T09:59:59Z".into(),
            at: "2026-11-15T09:59:59Z".into(),
            scope: culprit_core::MeasurementScope::Node,
            population: ActivityPopulation::NodeClientBackendsAndConnectionWorkers,
            native_rows: 1,
            observations: 1,
            coverage: StateSourceCoverage::collected(format!("ysql-activity-{NODE}"), 1),
        }),
    }
}
pub(crate) fn original_focus() -> ActivityRequestFocus {
    let mut original =
        culprit_core::telemetry::family_activity::decode_row(actor(BACKEND, REQUEST), "16384").unwrap().facts.unwrap();
    original.key.session.id = format!("{NODE}/42");
    original.blocking_status = ActivityBlockingStatus::Unknown;
    original.statement_identity.as_mut().unwrap().qualifiers.insert("node".into(), NODE.into());
    focus_from(&original_source(), original)
}
pub(crate) fn focus_from(source: &CollectionDescription, original: ActivityObservation) -> ActivityRequestFocus {
    let roster = culprit_portable_roster::builtin_roster();
    let snapshot = source.observation.activity().unwrap();
    let capture = CaptureIdentity {
        observation_id: "original-maintenance".into(),
        revision: Some(CaptureRevision {
            outbox_id: digest(b"maintenance parent outbox"),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let exported = ExportedRecord::new_in(
        source,
        &capture,
        original.clone().into(),
        roster.require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    let parent =
        DiagnosticEvidenceRef::from_export(source, &digest(b"maintenance parent manifest"), &exported, 0).unwrap();
    let focus = ActivityRequestFocus {
        parent,
        target: source.target.clone(),
        partition: source.partition.clone(),
        database_writable: snapshot.database_writable,
        source: source.source.clone(),
        epoch: snapshot.epoch.clone().unwrap(),
        original_observed_at: snapshot.at.clone(),
        statement_identity: original.statement_identity.clone().unwrap(),
        original,
    };
    assert!(focus.is_valid());
    focus
}
