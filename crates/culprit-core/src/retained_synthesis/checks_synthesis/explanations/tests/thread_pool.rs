//! The row that opened an incident names its sessions, and other rows of the same read have what they ran.
use super::{
    DiagnosticEpisode, EvidenceFamily, IncidentExplanations, NativeProjection, ReadOnlyFixture, SourceObservation,
    TelemetryRecord,
};
use crate::{
    Observation,
    facts::EngineFact,
    telemetry::{
        CollectionDescription, DiagnosticOriginalRow, NativeDataset, SnapshotDataset, StateSnapshotDescription,
        observe_diagnostic_original,
    },
};
use culprit_model::{
    Counter, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity, StateSourceCoverage,
    plan::{DefinitionPayload, digest},
};
use culprit_mysql_knowledge::{
    capture_dataset::MysqlCaptureDataset,
    facts::MysqlFact,
    galera::MARIADB_SERVER_UID_NAMESPACE,
    thread_pool::{
        MARIADB_THREAD_POOL_GROUPS, MariadbThreadGroup,
        sessions::{GroupSession, SOURCE as SESSIONS, ThreadGroupSession},
    },
};
use culprit_protocol::declared_reads::ReadRow;
use culprit_protocol::{CollectionTarget, SourcePartition};

fn session(id: &str, running_ms: u64, sql: &str) -> ThreadGroupSession {
    ThreadGroupSession {
        group: 1,
        seen: GroupSession {
            session: id.into(),
            login: None,
            host: None,
            application: None,
            database: None,
            state: None,
            running_ms: Counter::new(running_ms),
            query: format!("{id}0"),
        },
        statement: DefinitionPayload::from_redacted_text(sql.into()),
    }
}

/// The one group that stands still, and who has its threads.
fn read(sessions: &[ThreadGroupSession]) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let server = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MYSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new(MARIADB_SERVER_UID_NAMESPACE),
        native: NativeIdentity::new("iFL88RG7XPipmQ5HOnA9iLqJw6w="),
    };
    let listed = u32::try_from(sessions.len()).unwrap();
    let source = CollectionDescription {
        target: CollectionTarget::Shared(server.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(server), epoch: Some(digest(b"native start")) },
        source: MARIADB_THREAD_POOL_GROUPS.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(NativeDataset::Mysql(MysqlCaptureDataset::ThreadPool)),
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            records: listed + 1,
            sources: vec![
                StateSourceCoverage::collected(MARIADB_THREAD_POOL_GROUPS.into(), 1),
                StateSourceCoverage::collected(SESSIONS.into(), listed),
            ],
        }),
    };
    let group = MariadbThreadGroup { group: 1, active: 2, standby: 0, queued: 5, stalled: true };
    let group = Observation::from_counters(MARIADB_THREAD_POOL_GROUPS, group.counters().unwrap()).unwrap();
    let ran = |one: &ThreadGroupSession| {
        let fact = EngineFact::Mysql(MysqlFact::ThreadGroupSession(Box::new(one.clone())));
        Observation::engine_sample(SESSIONS, one.key().unwrap(), fact)
    };
    let rows = std::iter::once(group).chain(sessions.iter().map(ran));
    (source, rows.map(TelemetryRecord::Operational).collect())
}

pub(super) fn incident(opened: &NativeProjection<'_>) -> DiagnosticEpisode {
    let references: Vec<_> = (0..opened.records().len()).map(|at| opened.reference(at).unwrap()).collect();
    let rows = opened.records().iter().zip(&references);
    let rows: Vec<_> =
        rows.map(|(row, reference)| DiagnosticOriginalRow { reference, record: &row.row().record }).collect();
    let at = "2020-01-01T12:00:02Z";
    let update = observe_diagnostic_original(opened.source(), opened.original(), &rows, None, &[], at).unwrap();
    let [revision] = update.revisions.as_slice() else { panic!("one incident: {:?}", update.revisions) };
    revision.episode.clone()
}

#[tokio::test]
async fn each_session_that_an_incident_names_has_the_statement_that_it_ran_itself() {
    let sessions = [session("5", 90_000, "SELECT sum(total) FROM orders"), session("9", 2_000, "DELETE FROM carts")];
    let (source, rows) = read(&sessions);
    let families = [EvidenceFamily::OperationalSamples];
    let capture = ReadOnlyFixture::capture_selected(source, rows, 1, "2020-01-01T12:00:01Z", &families).await;
    let opened = capture.verified_original().unwrap();
    let roster = culprit_portable_roster::builtin_roster();
    let answer = IncidentExplanations::new(&[&opened]).for_episode_in(&incident(&opened), &roster).unwrap();
    let named = &answer.explanation.participants.entries;
    let ran = named.iter().flat_map(|one| &one.statements).map(|ran| &ran.statement().sql);
    assert_eq!(ran.collect::<Vec<_>>(), sessions.each_ref().map(|one| &one.statement), "{named:#?}");
}
