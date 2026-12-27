use super::*;
use crate::maintenance_progress::{YsqlIndexBuildProgress, YsqlMaintenanceProgressObservation};
use culprit_model::{ActivityKey, NativeActivityIdentity};
use culprit_protocol::own_rows::test_support::NoRows;

type Fact = YugabyteFact<MaintenanceProgressSnapshot<(), ()>>;

#[test]
fn the_statement_of_an_index_build_is_hidden_where_it_is() {
    let build = YsqlMaintenanceProgressObservation {
        observed_at: "2026-03-01T10:00:00Z".into(),
        actor: ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: "backend".into() },
            request: None,
            transaction: None,
        },
        statement: Some(NativeIdentity::new("native-statement")),
        database_oid: "16384".into(),
        relation_oid: "16385".into(),
        index_oid: Some("16386".into()),
        command: crate::family::maintenance_command::MaintenanceCommand::CreateIndex,
        phase: "building index".into(),
        progress: Box::<YsqlIndexBuildProgress>::default(),
    };
    let mut fact = Fact::MaintenanceProgress(Box::new(build));
    RequiredAnswers::<NoRows>::redact_maintenance_statement(&mut fact, &|statement| statement.id = "hidden".into());
    let Fact::MaintenanceProgress(build) = &fact else { panic!("the same row") };
    assert_eq!(build.statement, Some(NativeIdentity::new("hidden")));
    assert_eq!(build.actor.session.id, "42", "only the statement can hold text of a customer");
}
