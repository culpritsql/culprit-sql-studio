use super::*;
use culprit_model::ErrorCode;
use culprit_protocol::NativeReadContext;

mod common;
mod detailed;
mod locks;

#[test]
fn counter_queries_keep_default_scope_separate_from_governed_reads() {
    let shared = counter_query(CounterRead::Shared);
    let instance = counter_query(CounterRead::Instance);
    let pool = counter_query(CounterRead::Pool);
    assert!(!shared.contains("sys.dm_resource_governor_workload_groups"));
    assert!(instance.contains("sys.dm_resource_governor_workload_groups"));
    assert!(instance.contains("CONVERT(varchar(40),@counter_observed_at,127)+'Z' AS observed_at"));
    assert!(!instance.contains("AS updateability"));
    assert!(pool.contains("AS updateability,"));
    assert_eq!(
        pool.replace(",CONVERT(nvarchar(60),DATABASEPROPERTYEX(DB_NAME(),N'Updateability')) AS updateability", ""),
        instance
    );
}

/// This read also runs while query memory is short, and then it must not wait for some itself.
#[test]
fn groups_and_pools_are_looked_up_by_name_without_query_memory() {
    for read in [CounterRead::Instance, CounterRead::Pool] {
        let sql = counter_query(read);
        assert!(!sql.contains("HASH JOIN") && sql.ends_with("OPTION(FORCE ORDER,LOOP JOIN,MAXDOP 1)"), "{sql}");
        for key in ["PRIMARY KEY(name_key,group_id)", "PRIMARY KEY(name_key,pool_id)"] {
            assert_eq!(sql.matches(key).count(), 1, "{key}");
        }
        // For more rows the server would sort what it inserts.
        assert_eq!(sql.matches("OPTIMIZE FOR(@every=1)").count(), sql.matches("INSERT @").count());
    }
    assert!(!counter_query(CounterRead::Shared).contains("@groups"), "it needs no names");
}

#[test]
fn fixed_inventory_fits_the_native_row_ceiling() {
    let profile = &PROFILE;
    assert_eq!(profile.fields.len(), 34);
    let mut fields = std::collections::BTreeSet::new();
    let mut slots = 0;
    for field in profile.fields {
        assert!(fields.insert(field.id));
        slots += match field.instances {
            PerformanceCounterInstances::Named(instances) => instances.len(),
            _ => 1,
        };
        assert!(!field.native_name.contains('\''));
        if let PerformanceCounterInstances::Named(instances) = field.instances {
            assert!(instances.iter().all(|instance| !instance.contains('\'')));
        }
    }
    assert_eq!(slots, 59);
    assert!(slots <= MAX_NATIVE_COUNTERS);
    assert_eq!(profile.fields.iter().filter(|field| field.application).count(), 6);
    let log = profile.fields.iter().find(|field| field.id == "log_bytes_flushed").unwrap();
    assert!(log.matches("SQLServer:Databases", log.native_name, Some("_Total")));
    assert!(!log.matches("SQLServer:Databases", log.native_name, Some("app")));
}

#[test]
fn native_types_authorize_semantics_and_not_the_counter_suffix() {
    let profile = &PROFILE;
    let field = profile.fields.iter().find(|field| field.id == "compilations").unwrap();
    assert_eq!(field.meaning(272_696_576), (CounterNature::Cumulative, CounterUnit::Count));
    assert_eq!(field.meaning(65_792), (CounterNature::Unknown, CounterUnit::Unknown));
    assert_eq!(field.meaning(42), (CounterNature::Unknown, CounterUnit::Unknown));
    let gauge = profile.fields.iter().find(|field| field.id == "grants_pending").unwrap();
    assert_eq!(gauge.meaning(65_792), (CounterNature::Gauge, CounterUnit::Count));
    assert_eq!(gauge.meaning(272_696_576), (CounterNature::Unknown, CounterUnit::Unknown));
}

/// The primary and each of its readable copies count for themselves. So a read that doesn't say which one it was belongs to
/// nobody.
#[tokio::test]
async fn the_counters_of_a_database_belong_to_a_server_that_said_whether_it_can_be_written() {
    let owner = crate::local_source::fixture::local_owner("2020-01-01T00:00:00Z").await;
    let context = owner.completed(&owner).unwrap();
    let native = owner.native_identity().unwrap();
    let source = crate::read_sources::resources::PERFORMANCE_COUNTERS.id;
    let coverage = [StateSourceCoverage::unavailable(source.into(), ErrorCode::PermissionDenied, None)];
    let bound = |writable| {
        let context = NativeReadContext { database_writable: writable, ..context.clone() };
        DatabaseCounterRead::bind(context, &native, &coverage).is_ok()
    };
    assert!(bound(Some(true)) && bound(Some(false)));
    assert!(!bound(None));
}
