use super::fixture::row;
use super::*;
use crate::resources::pool::fixture::identity_row;
use crate::resources::reads::history::fixture::window;
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::FakeRead;
use culprit_model::Result;
use culprit_model::resources::{ResourceMetricSample, ResourceStatistic, ResourceUnit};
use culprit_protocol::CollectionTarget;

fn decode_metrics(row: &NativeRow, pricing: PoolPricing) -> Result<Vec<ResourceMetricSample>> {
    Ok(PoolResourceSample::decode(row, pricing)?.into_parts().1)
}

#[tokio::test]
async fn member_routes_share_a_native_pool_identity_without_claiming_a_database_or_incarnation() {
    let mut reader = FakeRead::new(vec![
        Ok(vec![identity_row()]),
        Ok(vec![replace(
            &identity_row(),
            &[
                ("incarnation", Val::Text("another-logical-member".into())),
                ("physical_incarnation", Val::Text("another-physical-member".into())),
            ],
        )]),
    ]);
    let (first, _) = identity(&mut reader).await.unwrap();
    let first = first.pool;
    let (second, _) = identity(&mut reader).await.unwrap();
    let second = second.pool;
    let (first, second) = (first.unwrap(), second.unwrap());
    assert_eq!(first.identity.telemetry_id().unwrap(), second.identity.telemetry_id().unwrap());
    assert!(first != second);
    assert_eq!(first.identity.kind, SharedResourceKind::Pool);
    assert_eq!(first.identity.namespace.id, "fixture-server");
    assert_eq!(first.identity.native.id, "fixture-pool");
    assert!(reader.calls.iter().all(|call| call.limit == 2 && call.sql.contains("/* culprit */")));
    assert!(!reader.calls[0].sql.contains("JOIN sys.database_service_objectives"));
}

#[tokio::test]
async fn a_nonpooled_database_is_absent_and_invalid_metadata_or_an_unknown_role_is_never_guessed() {
    let mut reader = FakeRead::new(vec![Ok(vec![replace(&identity_row(), &[("pool_name", Val::Null)])])]);
    assert!(identity(&mut reader).await.unwrap().0.pool.is_none());
    for (role, writable) in [("READ_WRITE", true), ("READ_ONLY", false)] {
        let row = replace(&identity_row(), &[("updateability", Val::Text(role.into()))]);
        let (membership, _) = identity(&mut FakeRead::new(vec![Ok(vec![row])])).await.unwrap();
        assert_eq!((membership.writable, membership.pool.is_some()), (writable, true), "{role}");
    }
    for rows in [vec![], vec![identity_row(), identity_row()]] {
        let mut reader = FakeRead::new(vec![Ok(rows)]);
        assert!(
            identity(&mut reader).await.is_err(),
            "hidden or ambiguous membership is not proof of an unpooled database"
        );
    }
    for changes in [
        vec![("pool_name", Val::Text("".into()))],
        vec![("server_name", Val::Null)],
        vec![("updateability", Val::Null)],
        vec![("cpu_limit", Val::Float(f64::NAN))],
    ] {
        let mut reader = FakeRead::new(vec![Ok(vec![replace(&identity_row(), &changes)])]);
        assert!(identity(&mut reader).await.is_err());
    }
}

#[test]
fn pool_fields_preserve_unknown_values_shared_scope_and_native_aggregation_limits() {
    let metrics = decode_metrics(&row("2020-01-01T06:00:15Z"), PoolPricing::Vcore).unwrap();
    let metric = |key: &str| metrics.iter().find(|metric| metric.key == key).unwrap();
    assert_eq!(metric("cpu").value, Some(0.0));
    assert_eq!(metric("data_io").value, None);
    assert_eq!(metric("edtu").value, None);
    assert_eq!(metric("used_storage").value, Some(512.0 * 1024.0 * 1024.0));
    assert_eq!(metric("used_storage").unit, ResourceUnit::Bytes);
    assert_eq!(metric("workers").statistic, ResourceStatistic::Maximum);
    assert!(metrics.iter().all(|metric| metric.period_ms.is_none()));
    let pool = SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Pool,
        namespace: NativeIdentity::new("fixture-server"),
        native: NativeIdentity::new("fixture-pool"),
    };
    let target = CollectionTarget::Shared(pool);
    assert!(metric("cpu").describes_subject(target.measurement_scope()));
    assert!(!metric("instance_memory").describes_subject(target.measurement_scope()));
    let dtu = decode_metrics(&row("2020-01-01T06:00:15Z"), PoolPricing::Dtu).unwrap();
    assert_eq!(dtu.iter().find(|metric| metric.key == "edtu").unwrap().value, Some(0.0));
    for value in [Val::Float(-1.0), Val::Float(f64::INFINITY), Val::Text("unknown".into())] {
        assert!(
            decode_metrics(&replace(&row("2020-01-01T06:00:15Z"), &[("avg_cpu_percent", value)]), PoolPricing::Vcore)
                .is_err()
        );
    }
}

#[tokio::test]
async fn pool_history_reuses_bound_selection_and_validates_the_overflow_witness() {
    let mut reader = FakeRead::new(vec![
        Ok(vec![identity_row()]),
        Ok(vec![row("2020-01-01T06:00:15Z"), row("2020-01-01T06:00:30Z")]),
    ]);
    let context = identity(&mut reader).await.unwrap().0.pool.unwrap();
    assert_eq!(windowed(&mut reader, &context, &window(), None, 1).await.unwrap().len(), 2);
    let call = &reader.calls[1];
    assert_eq!(call.limit, 2);
    assert!(call.sql.contains("sys.dm_elastic_pool_resource_stats"));
    assert!(!call.sql.contains("avg_storage_percent"));
    assert!(!call.sql.contains("replica_role"));
    assert!(!call.sql.contains("2020-01-01"));
    for invalid in [vec![row("2020-01-01T06:00:15Z"), row("2020-01-01T06:00:15Z")], vec![row("2020-01-01T06:01:00Z")]] {
        let mut reader = FakeRead::new(vec![Ok(invalid)]);
        assert!(windowed(&mut reader, &context, &window(), None, 1).await.is_err());
    }
}

#[test]
fn pool_accounting_cannot_borrow_a_member_database_hyperscale_profile() {
    let native = row("2020-01-01T06:00:15Z");
    let mut fields: Vec<_> = native.columns().map(|(key, value)| (key, value.clone())).collect();
    fields.extend([
        ("engine_edition", Val::Int(5)),
        ("database_edition", Val::Text("Hyperscale".into())),
        ("replica_id", Val::Text("91487244-730d-4b83-8e49-d482241c7288".into())),
    ]);
    let (at, metrics) = PoolResourceSample::decode(&NativeRow::of(&fields), PoolPricing::Vcore).unwrap().into_parts();
    assert_eq!(at, "2020-01-01T06:00:15.000000000Z");
    let keys: Vec<&str> = metrics.iter().map(|metric| metric.key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "cpu",
            "data_io",
            "log_write",
            "workers",
            "sessions",
            "instance_memory",
            "instance_cpu",
            "edtu",
            "instance_vcores",
            "used_storage",
            "allocated_storage",
            "storage_limit",
            "used_storage_percent",
            "allocated_storage_percent",
        ]
    );
}
