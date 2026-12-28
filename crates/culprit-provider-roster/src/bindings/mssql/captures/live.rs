//! Project settled SQL Server activity after validating the whole original census.

use culprit_core::{LiveState, telemetry::*};
use culprit_model::error::Result;
use culprit_mssql::activity::live::{LiveReading, LiveSessionInput, project_validated};

pub(crate) fn bind_live(read: LiveReading) -> Result<LiveState> {
    let frame = read.census;
    let taken_at = frame.snapshot.at.clone();
    let description = CollectionDescription::of_read(
        frame.context.target.clone(),
        frame.context.partition.clone(),
        culprit_core::source_id::SESSIONS,
        SourceObservation::plain_activity(frame.snapshot),
    );
    let (observations, statements): (Vec<_>, Vec<_>) =
        frame.rows.into_iter().map(|row| (super::bind_activity_point(row.point), row.sql)).unzip();
    let activity_census = ActivityCensusRead { source: description, observations, read_complete: true };
    let projected = {
        let census = ActivityFrameEvidence::from_native(
            &activity_census.source,
            &activity_census.observations,
            &frame.context,
            culprit_mssql::ID,
        )?;
        project_validated(
            activity_census.observations.iter().zip(statements).map(|(row, sql)| {
                LiveSessionInput::from_activity_point(
                    row,
                    sql,
                    census.has_session_generation_authority(&row.key.session),
                )
            }),
            read.action_context.as_ref(),
        )
    };
    let (sessions, session_actions, waits) = projected.into_live_parts();
    Ok(LiveState {
        finished: culprit_core::model::FinishedRead::notes_beside_blocking(),
        session_census: None,
        activity_census: Some(Box::new(activity_census)),
        notes: culprit_checks::blocking::with_missing_parts(read.notes, &read.missing),
        taken_at,
        waits,
        sessions,
        session_actions,
        session_actions_note: None,
        session_action_route: None,
        blocking: None,
    })
}

#[cfg(test)]
mod tests {
    use super::bind_live;
    use culprit_model::error_detail::CollectionStop;
    use culprit_model::{
        ActivityKey, ActivityScopeBasis, DatabaseIdentity, MeasurementScope, NativeActivityIdentity, NativeIdentity,
        SharedResourceIdentity, SharedResourceKind, StateSourceCoverage,
        plan::{ActivityClient, DefinitionPayload, PayloadUnavailable},
    };
    use culprit_mssql::activity::{
        MssqlActivityPoint,
        live::{LiveParticipant, LiveReading},
    };
    use culprit_protocol::activity::{ActivityBlockingStatus, ActivityCounters, ActivityFrame, ActivityPoint};
    use culprit_protocol::{
        ActivityPopulation, ActivitySnapshotDescription, NativeReadContext, SourcePartition,
        activity::MAX_ACTIVITY_FRAME_OBSERVATIONS,
    };

    fn participant(session_id: &str, session_generation: &str, request_id: &str) -> LiveParticipant {
        LiveParticipant {
            point: MssqlActivityPoint::from(ActivityPoint {
                blocking_status: ActivityBlockingStatus::Known,
                last_request_age_ms: None,
                transaction_age_ms: None,
                open_transactions: None,
                session_counters: ActivityCounters::default(),
                request_counters: Some(ActivityCounters::default()),
                session_context: None,
                key: ActivityKey {
                    session: NativeActivityIdentity { id: session_id.into(), generation: session_generation.into() },
                    request: Some(NativeActivityIdentity {
                        id: request_id.into(),
                        generation: "2026-01-01T00:00:01Z".into(),
                    }),
                    transaction: None,
                },
                idle: false,
                scope: ActivityScopeBasis::RequestDatabase,
                state: "running".into(),
                database: Some("shop".into()),
                command: Some("SELECT".into()),
                elapsed_ms: Some(culprit_model::Counter::new(500)),
                waiting_on_lock: Some(false),
                wait: None,
                query_hash: None,
                statement_identity: Some(NativeIdentity::new("stmt-1")),
                code: None,
                client: Some(ActivityClient {
                    user: Some("app_user".into()),
                    application: Some("worker".into()),
                    host: Some("app-host".into()),
                }),
                statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
                previous: None,
                statement_maintenance: None,
            }),
            sql: Ok("SELECT 1".into()),
        }
    }

    fn reading(header_observations: u32, rows: Vec<LiveParticipant>) -> LiveReading {
        let context = NativeReadContext {
            target: DatabaseIdentity::server(culprit_mssql::ID, "shop", "sql.internal", 1433, None).into(),
            partition: SourcePartition::InstanceLocal {
                member: Some(SharedResourceIdentity {
                    engine: culprit_mssql::ID,
                    kind: SharedResourceKind::Instance,
                    namespace: NativeIdentity::new("ns"),
                    native: NativeIdentity::new("inst"),
                }),
                epoch: Some("a".repeat(64)),
            },
            database_writable: Some(true),
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:02Z".into(),
        };
        let snapshot = ActivitySnapshotDescription {
            epoch: Some("a".repeat(64)),
            database_writable: Some(true),
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:00:02Z".into(),
            at: "2026-01-01T00:00:02Z".into(),
            scope: MeasurementScope::Database,
            population: ActivityPopulation::UserSessionsCurrentRequestsAndBlockers,
            native_rows: header_observations,
            counted: Default::default(),
            observations: header_observations,
            coverage: StateSourceCoverage::collected(culprit_core::source_id::SESSIONS.into(), header_observations),
        };
        LiveReading {
            census: ActivityFrame { context: context.clone(), snapshot, rows },
            action_context: Some(context),
            notes: Vec::new(),
            missing: Vec::new(),
        }
    }

    #[test]
    fn invalid_header_takes_precedence_over_conflicting_session_generations() {
        let conflicting =
            vec![participant("51", "2026-01-01T00:00:00Z", "0"), participant("51", "2026-01-01T00:01:00Z", "1")];
        // Header claims 1 observation when 2 rows are present: header validation runs before ActivityIndex::new.
        let invalid_header = bind_live(reading(1, conflicting)).unwrap_err();
        assert_eq!(CollectionStop::from_error(&invalid_header), CollectionStop::InvalidPage);

        // With a valid header, conflicting session generations still fail with SourceChanged.
        let conflicting =
            vec![participant("51", "2026-01-01T00:00:00Z", "0"), participant("51", "2026-01-01T00:01:00Z", "1")];
        let changed = bind_live(reading(2, conflicting)).unwrap_err();
        assert_eq!(CollectionStop::from_error(&changed), CollectionStop::SourceChanged);

        // An oversized frame with conflicting generations is rejected as InvalidPage before projection.
        let mut oversized = Vec::with_capacity(MAX_ACTIVITY_FRAME_OBSERVATIONS + 1);
        oversized.push(participant("51", "2026-01-01T00:00:00Z", "0"));
        oversized.push(participant("51", "2026-01-01T00:01:00Z", "1"));
        for idx in 2..=MAX_ACTIVITY_FRAME_OBSERVATIONS {
            oversized.push(participant(&(idx + 100).to_string(), "2026-01-01T00:00:00Z", "0"));
        }
        let too_many = bind_live(reading(oversized.len() as u32, oversized)).unwrap_err();
        assert_eq!(CollectionStop::from_error(&too_many), CollectionStop::InvalidPage);
    }
}
