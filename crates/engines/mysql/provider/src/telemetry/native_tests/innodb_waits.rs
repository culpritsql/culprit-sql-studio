//! Verify that the ordinary operational capture exports the server's own counter windows.
use super::*;
use crate::connect::Flavor;
use culprit_mysql_knowledge::operations::INNODB_METRICS;
use mysql_async::prelude::Queryable;

#[tokio::test]
#[ignore = "requires the owned MySQL/MariaDB fixture"]
async fn operational_capture_owns_the_innodb_wait_counters_and_the_native_window() {
    let provider = fixture();
    let mut connection = provider.connector.connect(crate::connect::Scope::Database).await.unwrap();
    let flavor = provider.connector.flavor();
    let version = provider.connector.version().unwrap();
    let member = match crate::native::instance::configuration_query(flavor, version) {
        Some(query) => {
            let raw: String = connection.query_first(format!("/* culprit */ {query}")).await.unwrap().unwrap();
            Some(crate::native::instance::resource(flavor, &raw).unwrap().telemetry_id().unwrap())
        }
        None => None,
    };
    let enabled = match flavor {
        Flavor::Mysql => "STATUS='enabled'",
        Flavor::Mariadb => "ENABLED=1",
    };
    // The server's clock isn't in UTC here. In a session of the same zone UNIX_TIMESTAMP reads its times correctly.
    connection.query_drop("SET time_zone='SYSTEM'").await.unwrap();
    let utc =
        |time: &str| format!("DATE_FORMAT('1970-01-01'+INTERVAL UNIX_TIMESTAMP({time}) SECOND,'%Y-%m-%dT%H:%i:%sZ')");
    let native: Vec<(String, bool, Option<String>, Option<String>)> = connection
        .query(format!(
            "/* culprit */ SELECT NAME,{enabled},{},{} FROM information_schema.INNODB_METRICS
         WHERE NAME IN ('log_waits','buffer_pool_wait_free','lock_timeouts')",
            utc("TIME_ENABLED"),
            utc("TIME_RESET")
        ))
        .await
        .unwrap();
    connection.disconnect().await.unwrap();
    let (header, settled, records) = capture(&provider, MysqlSnapshotKind::Operational).await;
    let bounds = ObservationBounds::new(header.observed_from(), &settled.observed_until).unwrap();
    assert_eq!(native.len(), 3, "expected supported InnoDB metrics on the owned fixture");
    for (name, running, enabled_at, reset_at) in native {
        let set = records
            .iter()
            .find_map(|row| {
                let MysqlSnapshotRow::Operational(set) = &row.record else { return None };
                (row.source == INNODB_METRICS && set.identity.id == name).then_some(set)
            })
            .expect("mapped metric");
        assert_eq!(set.scope, culprit_model::MeasurementScope::Server);
        if !running {
            assert!(set.counters.is_empty());
            continue;
        }
        let canonical = |value: Option<String>| value.map(|v| canonical_time(&v).unwrap());
        let enabled_at = canonical(enabled_at);
        let reset_at = canonical(reset_at);
        assert_eq!(set.properties.get("counter_member"), member.as_ref());
        assert_eq!(set.properties.get("time_enabled"), enabled_at.as_ref());
        assert_eq!(set.properties.get("time_reset"), reset_at.as_ref());
        assert!(bounds.contains(&set.properties["counter_observed_at"]));
        let sample = set.counters.iter().find(|s| s.key == "count_reset").unwrap();
        assert_eq!(
            sample.reset,
            reset_at.or(enabled_at).map_or(culprit_model::ResetMarker::Unknown, culprit_model::ResetMarker::At)
        );
        assert!(sample.value.integer().is_some());
    }
}
