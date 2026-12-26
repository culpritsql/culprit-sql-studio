use super::{
    ActivityKey, ActivityScopeBasis, CaptureIdentity, CollectionDescription, CurrentRequestWorkProfile,
    CurrentRequestWorkSnapshot, DefinitionPayload, ExportedRecord, FocusedRequestMembership, NativeActivityIdentity,
    NativeIdentity, SourceObservation, SourcePartition, TelemetryRecord, focus, snapshot, source,
};
use crate::telemetry::RequestFocusPolicy;
use crate::telemetry::{FocusedSnapshotHeader, SnapshotCaptureHeader};
use culprit_model::Counter;
use culprit_model::plan::PayloadUnavailable;
use culprit_postgres_knowledge::request_work::{
    PostgresCopyCommand, PostgresCopyIo, PostgresCopyProgress, copy::PostgresCopyWorkObservation,
};

fn pg_row(input: &CurrentRequestWorkSnapshot) -> &PostgresCopyWorkObservation {
    match &input.observations[0].body {
        crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
            crate::facts::PostgresFact::CurrentRequestWork(point),
        )) => point,
        _ => panic!(),
    }
}

fn edit_pg_row(input: &mut CurrentRequestWorkSnapshot, f: impl FnOnce(&mut PostgresCopyWorkObservation)) {
    let row = &mut input.observations[0];
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
        crate::facts::PostgresFact::CurrentRequestWork(point),
    )) = &mut row.body
    else {
        panic!()
    };
    f(point);
    if let Ok(key) = point.key() {
        row.key = key;
    }
}

pub(in crate::telemetry) fn copy_snapshot() -> CurrentRequestWorkSnapshot {
    let mut input = snapshot();
    input.profile = CurrentRequestWorkProfile::PostgresCopy;
    input.source = "pg_stat_progress_copy".into();
    input.coverage.source = input.source.clone();
    input.context.target = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "sample",
        "fixture.invalid",
        5432,
        None,
    )
    .into();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut input.context.partition else { panic!() };
    member.engine = culprit_portable_roster::engine_ids::POSTGRES;
    let actor = ActivityKey {
        session: NativeActivityIdentity { id: "42".into(), generation: "2020-01-01T10:00:00.000001Z".into() },
        request: Some(NativeActivityIdentity {
            id: "statement".into(),
            generation: "2020-01-01T11:00:00.000002Z".into(),
        }),
        transaction: None,
    };
    let statement_identity = culprit_postgres_knowledge::family::activity::statement_identity(
        &actor.session.id,
        &actor.session.generation,
        &actor.request.as_ref().unwrap().generation,
    );
    let point = PostgresCopyWorkObservation {
        observed_at: "2020-01-01T12:00:00.5Z".into(),
        actor,
        database: "sample".into(),
        scope: ActivityScopeBasis::SessionDatabase,
        statement_identity,
        statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        progress: Box::new(PostgresCopyProgress {
            database_oid: "16384".into(),
            relation_oid: "0".into(),
            command: PostgresCopyCommand::To,
            io_type: PostgresCopyIo::Pipe,
            bytes_processed: Some(Counter::new(9_223_372_036_854_775_807)),
            bytes_total: Some(Counter::new(0)),
            tuples_processed: Some(Counter::new(9_007_199_254_740_993)),
            tuples_excluded: Some(Counter::new(0)),
            tuples_skipped: None,
        }),
    };
    input.observations =
        vec![crate::Observation::engine_sample(input.source.as_str(), point.key().unwrap(), point.into())];
    input
}

#[test]
fn native_copy_counts_zero_total_and_query_relation_survive_exact_export_and_readback() {
    let roster = culprit_portable_roster::builtin_roster();
    let input = copy_snapshot();
    assert!(input.is_valid());
    let recovered: CurrentRequestWorkSnapshot = serde_json::from_slice(&serde_json::to_vec(&input).unwrap()).unwrap();
    assert_eq!(recovered, input);
    let progress = &pg_row(&recovered).progress;
    assert_eq!(progress.bytes_processed, Some(Counter::new(9_223_372_036_854_775_807)));
    assert_eq!(progress.bytes_total, Some(Counter::new(0)));
    assert_eq!(progress.tuples_processed, Some(Counter::new(9_007_199_254_740_993)));
    assert_eq!(progress.tuples_skipped, None);
    assert_eq!(progress.relation_oid, "0");
    let descriptor = source(&input);
    let row = ExportedRecord::new_in(
        &descriptor,
        &CaptureIdentity { observation_id: "copy-point".into(), revision: None },
        TelemetryRecord::Operational(input.observations[0].clone()),
        crate::test_support::engine(&roster, &descriptor.target.engine()),
    )
    .unwrap();
    assert!(row.record.is_valid());
    let json = serde_json::to_value(&row).unwrap();
    assert!(!json.to_string().contains("percent"));
    assert!(!json.to_string().contains("phase"));
}

#[test]
fn copy_identity_never_borrows_mysql_or_a_replaced_backend_request_or_database() {
    for case in ["engine", "session", "backend", "query", "request", "scope", "statement", "database"] {
        let mut input = copy_snapshot();
        match case {
            "engine" => {
                input.context.target = culprit_model::identity::DatabaseIdentity::server(
                    culprit_portable_roster::engine_ids::MYSQL,
                    "sample",
                    "fixture.invalid",
                    3306,
                    None,
                )
                .into()
            }
            "session" => edit_pg_row(&mut input, |point| point.actor.session.id = "43".into()),
            "backend" => edit_pg_row(&mut input, |point| {
                point.actor.session.generation = "2020-01-01T10:00:01.000000Z".into();
            }),
            "query" => edit_pg_row(&mut input, |point| {
                point.actor.request.as_mut().unwrap().generation = "2020-01-01T11:00:01Z".into();
            }),
            "request" => edit_pg_row(&mut input, |point| point.actor.request.as_mut().unwrap().id = "42".into()),
            "scope" => edit_pg_row(&mut input, |point| point.scope = ActivityScopeBasis::RequestDatabase),
            "statement" => edit_pg_row(&mut input, |point| {
                point.statement_identity = NativeIdentity::new("another-token");
            }),
            _ => edit_pg_row(&mut input, |point| point.database = "other".into()),
        }
        assert!(!input.is_valid(), "{case}");
    }
    let mut input = copy_snapshot();
    input.context.target = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::YUGABYTE,
        "sample",
        "fixture.invalid",
        5433,
        None,
    )
    .into();
    assert!(!input.is_valid(), "PostgreSQL SQL grammar does not authorize YSQL COPY facts");
}

#[test]
fn copy_unknowns_remain_unknown_and_malformed_native_numbers_are_not_repaired() {
    for field in ["database", "relation"] {
        for malformed in ["-1", "01", "18446744073709551616", "NaN"] {
            let mut input = copy_snapshot();
            edit_pg_row(&mut input, |point| match field {
                "database" => point.progress.database_oid = malformed.into(),
                _ => point.progress.relation_oid = malformed.into(),
            });
            assert!(!input.is_valid(), "{field}={malformed}");
        }
    }
    let mut input = copy_snapshot();
    edit_pg_row(&mut input, |point| point.progress.database_oid = "0".into());
    assert!(!input.is_valid());
    let mut input = copy_snapshot();
    input.observations.clear();
    assert!(!input.is_valid());
    assert!(input.is_valid_read(false));
    assert_eq!(input.result.membership, FocusedRequestMembership::Observed);
    assert_eq!(input.coverage.records, 1);
}

#[test]
fn the_authenticated_profile_remains_required_even_when_the_native_body_is_missing() {
    let mut input = copy_snapshot();
    let mut wrong = source(&input);
    let SourceObservation::Snapshot {
        header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile, .. })),
        ..
    } = &mut wrong.observation
    else {
        panic!()
    };
    *profile = Some(CurrentRequestWorkProfile::MysqlStatementEvent);
    assert!(!wrong.partition_is_consistent());
    assert!(!input.observations[0].fits_current_request_work_source(&wrong));
    input.observations.clear();
    assert!(input.is_valid_read(false));
    input.profile = CurrentRequestWorkProfile::MysqlStatementEvent;
    assert!(!input.is_valid_read(false));
    let value = serde_json::to_value(copy_snapshot()).unwrap();
    for replacement in [None, Some("unknown-profile")] {
        let mut damaged = value.clone();
        match replacement {
            None => {
                damaged.as_object_mut().unwrap().remove("profile");
            }
            Some(value) => damaged["profile"] = serde_json::json!(value),
        }
        assert!(serde_json::from_value::<CurrentRequestWorkSnapshot>(damaged).is_err());
    }
    let mut header = serde_json::to_value(source(&copy_snapshot())).unwrap();
    let fields = header["observation"]["data"]["header"]["data"].as_object_mut().unwrap();
    assert!(fields.remove("profile").is_some());
    assert!(serde_json::from_value::<CollectionDescription>(header).is_err());
}

#[test]
fn a_logical_copy_origin_stays_structural_without_receiving_current_member_authority() {
    let input = copy_snapshot();
    let mut original = focus(&input, SourcePartition::Target);
    assert!(original.is_current_request_work_focus());
    original.target = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::YUGABYTE,
        "sample",
        "fixture.invalid",
        5433,
        None,
    )
    .into();
    assert!(
        !original.is_current_request_work_focus(),
        "shared SQL grammar does not confer the PostgreSQL COPY profile"
    );
}

#[test]
fn native_copy_bigint_and_command_relation_contracts_reject_impossible_values_without_unsigned_repair() {
    let mut input = copy_snapshot();
    edit_pg_row(&mut input, |point| point.progress.bytes_processed = Some(Counter::new(i64::MAX as u64)));
    assert!(input.is_valid());
    let mut invalid = input.clone();
    edit_pg_row(&mut invalid, |point| point.progress.bytes_processed = Some(Counter::new(9_223_372_036_854_775_808)));
    assert!(!invalid.is_valid());
    for counter in ["bytes_total", "tuples_processed", "tuples_excluded", "tuples_skipped"] {
        let mut invalid = input.clone();
        edit_pg_row(&mut invalid, |point| {
            point.progress.command = PostgresCopyCommand::From;
            point.progress.relation_oid = "16420".into();
            let field = match counter {
                "bytes_total" => &mut point.progress.bytes_total,
                "tuples_processed" => &mut point.progress.tuples_processed,
                "tuples_excluded" => &mut point.progress.tuples_excluded,
                _ => &mut point.progress.tuples_skipped,
            };
            *field = Some(Counter::new(9_223_372_036_854_775_808));
        });
        assert!(!invalid.is_valid(), "{counter}");
    }
    let mut impossible = input.clone();
    edit_pg_row(&mut impossible, |point| point.progress.command = PostgresCopyCommand::From);
    assert!(!impossible.is_valid(), "COPY FROM does not copy a SELECT query");
    edit_pg_row(&mut impossible, |point| point.progress.relation_oid = "16420".into());
    assert!(impossible.is_valid());
    edit_pg_row(&mut impossible, |point| {
        point.progress.command = PostgresCopyCommand::To;
        point.progress.bytes_total = Some(Counter::new(1));
    });
    assert!(!impossible.is_valid(), "COPY TO has no source-file size");
    edit_pg_row(&mut impossible, |point| point.progress.bytes_total = None);
    assert!(impossible.is_valid());
}
