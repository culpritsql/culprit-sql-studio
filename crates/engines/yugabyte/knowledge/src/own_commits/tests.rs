use super::*;
use crate::{
    family::maintenance_command::MaintenanceCommand, maintenance_progress::YsqlMaintenanceProgressObservation,
};
use culprit_model::{ActivityKey, NativeActivityIdentity};

type Fact = YugabyteFact<()>;

#[test]
fn a_running_index_build_is_a_row_and_a_whole_read_is_not() {
    let running = Fact::MaintenanceProgress(Box::new(YsqlMaintenanceProgressObservation {
        observed_at: "2026-01-01T00:00:00Z".into(),
        actor: ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: "g1".into() },
            request: None,
            transaction: None,
        },
        statement: None,
        database_oid: "13".into(),
        relation_oid: "100".into(),
        index_oid: Some("101".into()),
        command: MaintenanceCommand::CreateIndex,
        phase: "backfilling".into(),
        progress: Box::default(),
    }));
    assert!(matches!(running.commit_row(), Some(CommitRow::Own(row)) if *row == running));
    assert_eq!(running.commit_words().unwrap().summary, crate::family::maintenance_commit_context());
    let read = Fact::MaintenanceProgressRead(Box::new(()));
    assert!(read.commit_row().is_none() && read.commit_words().is_none());
}
