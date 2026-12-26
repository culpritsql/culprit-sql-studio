use super::*;
use crate::maintenance_progress::{
    PostgresIndexBuildProgress, PostgresMaintenanceProgressObservation, PostgresMaintenanceWork,
};
use culprit_model::{ActivityKey, NativeActivityIdentity};
use family_knowledge::maintenance_command::MaintenanceCommand;

type Fact = PostgresFact<(), (), (), (), (), ()>;

#[test]
fn a_running_index_build_is_a_row_but_not_the_one_that_blocks_somebody() {
    let build = PostgresMaintenanceProgressObservation {
        observed_at: "2026-01-01T00:00:00Z".into(),
        actor: ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: "g1".into() },
            request: None,
            transaction: None,
        },
        statement: None,
        database_oid: "16384".into(),
        relation_oid: "16385".into(),
        index_oid: Some("16386".into()),
        command: MaintenanceCommand::CreateIndexConcurrently,
        phase: "building index".into(),
        work: PostgresMaintenanceWork::IndexBuild { progress: Box::new(PostgresIndexBuildProgress::default()) },
    };
    let running = Fact::MaintenanceProgress(Box::new(build.clone()));
    assert!(matches!(running.commit_row(), Some(CommitRow::Own(row)) if *row == running));
    let said = running.commit_words().unwrap();
    assert_eq!(said.summary, crate::family::maintenance_commit_context());
    assert!(said.limitation.is_none());
    for other in [Fact::BlockingMaintenanceProgress(Box::new(build)), Fact::ReadableSecondaryRecoveryScope] {
        assert!(other.commit_row().is_none() && other.commit_words().is_none(), "{other:?}");
    }
}
