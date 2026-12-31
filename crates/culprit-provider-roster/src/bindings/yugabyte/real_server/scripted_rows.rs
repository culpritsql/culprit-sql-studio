//! The scripted nodes of the incident tests answer as the documentation says. Here a real node of the same release is
//! asked the same statements.
use super::{binding, capture_source, spec};
use chrono::{TimeDelta, Utc};
use culprit_core::telemetry::{CollectionSelection, SnapshotDataset};
use culprit_pgwire::scripted_server::Server;
use culprit_pgwire_host::{
    INTERACTIVE,
    scripted_rows::{all_differences, one},
};
use culprit_protocol::connection::ConnectionSpec;
use culprit_read::scripted_trouble::Moment;
use culprit_yugabyte_provider::troubles::troubles_of;
use std::{collections::BTreeMap, sync::Arc};

/// The database of the scripted nodes. The real one has another number.
const SCRIPTED_DATABASE: &str = "16384";

#[tokio::test]
#[ignore = "requires the owned YugabyteDB fixture"]
async fn a_real_node_has_every_column_that_the_scripted_ones_answer_with() {
    let engine = binding(&spec()).unwrap().0.engine();
    let connector = culprit_yugabyte_provider::native_test_connector(&spec(), engine).unwrap();
    let real = connector.connect_unsettled_for_test(INTERACTIVE).await.unwrap();
    // The reads choose their statements by it.
    let version = one(&real, "SELECT pg_catalog.current_setting('server_version')").await.unwrap();
    let mut statements = BTreeMap::new();
    for trouble in troubles_of(version.leak()) {
        let lasts_from = Utc::now() - TimeDelta::seconds(200);
        let moment = move || Moment { now: Utc::now(), lasts_from, over_from: lasts_from + TimeDelta::hours(1) };
        let running = (trouble.start)(Arc::new(moment)).await;
        let scripted = binding(&ConnectionSpec {
            port: Some(running.port),
            database: Some("shop".into()),
            options: trouble.options.into_iter().map(|(name, value)| (name.into(), value)).collect(),
            ..spec()
        });
        let scripted = scripted.unwrap();
        for selection in [
            CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
            CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
            CollectionSelection::plain_activity(),
        ] {
            capture_source(&scripted, selection).await;
        }
        assert!(running.unknown.all().is_empty(), "{}: {:?}", trouble.kind, running.unknown.all());
        statements.extend(running.server.downcast::<Server>().unwrap().answered());
    }
    let database = one(&real, "SELECT oid::text FROM pg_catalog.pg_database WHERE datname=current_database()").await;
    let database = database.unwrap();
    let statements = statements.into_iter().map(|(sql, reply)| (sql.replace(SCRIPTED_DATABASE, &database), reply));
    let wrong = all_differences(&real, statements).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}
