use super::*;
use crate::native::activity::test_support::row;
pub(crate) use culprit_mysql_knowledge::reads::capture::progress::test_support::*;
pub(crate) fn connector() -> Arc<Connector> {
    Arc::new(
        Connector::new(&culprit_protocol::connection::ConnectionSpec {
            host: "fixture.invalid".into(),
            database: Some("shop".into()),
            user: Some("unused".into()),
            ..Default::default()
        })
        .unwrap(),
    )
}
fn original_context(partition: SourcePartition) -> NativeReadContext {
    NativeReadContext {
        target: culprit_model::DatabaseIdentity::server(
            culprit_mysql_knowledge::ID,
            "shop",
            "fixture.invalid",
            3306,
            None,
        )
        .into(),
        partition,
        observed_from: BEFORE.into(),
        observed_until: AFTER.into(),
        database_writable: Some(true),
    }
}

fn original_partition() -> SourcePartition {
    SourcePartition::InstanceLocal {
        member: Some(source_native::instance::resource(Flavor::Mysql, UUID).unwrap()),
        epoch: Some(source_native::local_context::process_epoch(STARTED_SECOND)),
    }
}

fn original_actor() -> source_native::activity::MysqlActivityPoint {
    source_native::activity::decode(&row(7, "Query", true), "shop", true).unwrap().unwrap()
}

#[cfg(test)]
pub(crate) fn original_focus() -> NativeRequestOrigin {
    original_focus_in(original_partition())
}

pub(super) fn original_focus_in(partition: SourcePartition) -> NativeRequestOrigin {
    let context = original_context(partition);
    let point = original_actor();
    RequestOrigin {
        target: &context.target,
        partition: &context.partition,
        database_writable: context.database_writable,
        actor: &point.key,
        observed_at: POINT,
        statement_identity: point.statement_identity.as_ref().unwrap(),
    }
    .into_owned()
}

#[cfg(feature = "native-test-support")]
pub async fn acquire_current_request_fixture() -> Result<(
    culprit_protocol::activity::ActivityFrame<source_native::activity::MysqlActivityPoint>,
    MysqlCurrentRequestRead,
)> {
    use culprit_protocol::activity::{ActivityFrame, ActivityPopulation, ActivitySnapshotDescription};
    let context = original_context(original_partition());
    let original = ActivityFrame {
        snapshot: ActivitySnapshotDescription {
            epoch: Some(source_native::local_context::process_epoch(STARTED_SECOND)),
            database_writable: context.database_writable,
            observed_from: context.observed_from.clone(),
            observed_until: context.observed_until.clone(),
            at: POINT.into(),
            scope: culprit_model::MeasurementScope::Database,
            population: ActivityPopulation::DefaultDatabaseConnections,
            native_rows: 1,
            observations: 1,
            coverage: StateSourceCoverage::collected(source_native::activity::SOURCE.into(), 1),
        },
        context,
        rows: vec![original_actor()],
    };
    let mut reader = reader(bound(AFTER, "8.4.0", Some(UUID), false, 100, true), Ok(vec![stage(&[])]), statement(&[]));
    let observed = current_request(
        &mut reader,
        connector().as_ref(),
        7,
        Some(original_focus_in(original_partition()).as_origin()),
        &bounded_budget(&CollectionBudget::default()),
    )
    .await?;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    Ok((original, observed.snapshot))
}

#[cfg(test)]
pub(super) async fn query_progress_from<R: super::OwnedRead>(
    reader: &mut R,
    connector: &super::Connector,
    session: u64,
    budget: &CollectionBudget,
    with_plan: bool,
) -> Result<MysqlProgress> {
    super::acquire_progress(reader, connector, session, budget, with_plan).await
}
