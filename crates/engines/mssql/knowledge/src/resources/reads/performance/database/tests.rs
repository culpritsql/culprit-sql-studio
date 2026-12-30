use super::fixture::{authority, frame, frames};
use super::*;
use crate::instance::fixture::{epoch, metadata};
use crate::resources::performance::{CounterRead, counter_query};
use crate::row::{Val, replace};
use crate::session::scripted::FakeRead;
use crate::session::{ReadResult, SqlServerSession};
use culprit_model::measurement::CounterUnit;
use culprit_model::native_counters::CounterNature;
use culprit_model::{MeasurementScope, ResetMarker};
use culprit_protocol::{CollectionStop, SourceShutdown};

pub(crate) struct Reader {
    pub inner: FakeRead,
    pub generation: Option<u64>,
    pub change_at: Option<u32>,
}
impl Reader {
    pub fn new(replies: Vec<ReadResult<Vec<NativeRow>>>) -> Self {
        Self { inner: FakeRead::new(replies), generation: Some(1), change_at: None }
    }
}
#[async_trait::async_trait]
impl SqlServerSession for Reader {
    fn declared_use(&self) -> culprit_protocol::recipes::ReadUse {
        culprit_protocol::recipes::ReadUse::EVERYTHING
    }
    fn engine(&self) -> culprit_model::Engine {
        crate::test_support::engine()
    }
    async fn query(&mut self, sql: &str, parameters: Vec<SqlParameter>, limit: usize) -> ReadResult<Vec<NativeRow>> {
        self.inner.query(sql, parameters, limit).await
    }
    fn queries(&self) -> u32 {
        self.inner.queries()
    }
    fn connection_generation(&self) -> Option<u64> {
        self.generation.map(|before| before + u64::from(self.change_at.is_some_and(|at| self.queries() >= at)))
    }
    async fn close(&mut self) -> SourceShutdown {
        self.inner.close().await
    }
}

async fn owner() -> Context {
    let mut reader =
        Reader::new(vec![Ok(vec![metadata()]), Ok(vec![epoch(100)]), Ok(vec![authority("2020-01-01T06:00:00Z")])]);
    Context::read(&mut reader, "fixture.invalid", 1433).await.unwrap()
}
#[tokio::test]
async fn selected_database_reuses_exact_decoder_and_local_native_identity_key_without_shared_totals() {
    let owner = owner().await;
    let mut reader = Reader::new(vec![Ok(frames())]);
    let read = read_current(&mut reader, 3, &owner).await.unwrap();
    assert_eq!(read.native_rows, 3);
    assert_eq!(read.sample.identity, owner.native_identity().unwrap());
    assert_eq!(read.sample.key().unwrap(), owner.capture_context().unwrap().epoch.unwrap());
    assert_eq!(read.sample.counters[0].value.integer(), Some(9_007_199_254_740_993));
    assert!(read.sample.counters.iter().all(|row| row.scope == MeasurementScope::Database
        && row.reset == ResetMarker::Unknown
        && row.native_instance.as_deref() == Some("shop")));
    assert!(read.sample.ratios.is_empty());
    assert_eq!(reader.queries(), 1);
    assert!(matches!(reader.inner.calls[0].parameters.as_slice(), [SqlParameter::Integer(7)]));
    assert_eq!(reader.inner.calls[0].limit, 4);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn counters_reject_foreign_or_hidden_catalog_name_role_database_generation_and_clock() {
    let owner = owner().await;
    for (field, value) in [
        ("native_instance", Val::Text("_Total".into())),
        ("native_instance", Val::Text("foreign".into())),
        ("selected_database_id", Val::Int(8)),
        ("selected_database", Val::Text("foreign".into())),
        ("catalog_matches", Val::Int(2)),
        ("catalog_visible", Val::Null),
        ("catalog_visible", Val::Int(0)),
        ("database_guid", Val::Null),
        ("database_guid", Val::Text("another".into())),
        ("database_file_guid", Val::Text("another".into())),
        ("recovery_fork_guid", Val::Text("another".into())),
        ("database_created", Val::Text("2019-01-01T04:00:00.3066668".into())),
        ("updateability", Val::Text("READ_ONLY".into())),
        ("updateability", Val::Null),
        ("counter_observed_at", Val::Text("2019-01-01T00:00:00Z".into())),
    ] {
        let mut rows = frames();
        rows[1] = replace(&rows[1], &[(field, value)]);
        let mut reader = Reader::new(vec![Ok(rows)]);
        assert!(read_current(&mut reader, 3, &owner).await.is_err(), "{field}");
        assert_eq!(reader.queries(), 1);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
#[tokio::test]
async fn absent_native_counter_rows_and_duplicates_are_unavailable_while_unknown_type_stays_raw() {
    let owner = owner().await;
    for rows in [
        vec![],
        vec![replace(&frame("Log Bytes Flushed/sec"), &[("native_object", Val::Null)])],
        vec![frame("Log Bytes Flushed/sec"), frame("Log Bytes Flushed/sec")],
    ] {
        let mut reader = Reader::new(vec![Ok(rows)]);
        assert!(read_current(&mut reader, 3, &owner).await.is_err());
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
    let mut reader =
        Reader::new(vec![Ok(vec![replace(&frame("Log Bytes Flushed/sec"), &[("native_type", Val::Int(42))])])]);
    let read = read_current(&mut reader, 3, &owner).await.unwrap();
    assert_eq!(read.sample.counters[0].nature, CounterNature::Unknown);
    assert_eq!(read.sample.counters[0].unit, CounterUnit::Unknown);
    assert_eq!(read.sample.counters[0].value.integer(), Some(9_007_199_254_740_993));
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[tokio::test]
async fn connection_generation_and_conservative_name_admission_fail_before_reusing_an_original_frame() {
    let owner = owner().await;
    let mut zero = Reader::new(vec![]);
    assert_eq!(
        CollectionStop::from_error(&read_current(&mut zero, 0, &owner).await.unwrap_err()),
        CollectionStop::RowLimit
    );
    assert_eq!(zero.queries(), 0);
    assert_eq!(zero.close().await, SourceShutdown::Quiescent);
    for name in ["_Total".to_owned(), " shop".into(), "shop ".into(), "x".repeat(128), "𐐀".repeat(64)] {
        let mut owner = owner.clone();
        owner.activity.database.database = name;
        let mut reader = Reader::new(vec![]);
        assert!(read_current(&mut reader, 3, &owner).await.is_err());
        assert_eq!(reader.queries(), 0);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
    let mut reader = Reader::new(vec![Ok(frames())]);
    reader.change_at = Some(1);
    assert_eq!(
        CollectionStop::from_error(&read_current(&mut reader, 3, &owner).await.unwrap_err()),
        CollectionStop::SourceChanged
    );
    assert_eq!(reader.queries(), 1);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}
#[test]
fn native_query_uses_one_bounded_catalog_witness_and_exact_binary_counter_instance_without_setup_or_full_counter_count()
{
    let sql = query(4).unwrap();
    for required in [
        "SELECT TOP (2) d.database_id",
        "CONVERT(varbinary(256),RTRIM(CONVERT(nvarchar(127),d.name)))=CONVERT(varbinary(256),@selected_name)",
        "HAS_PERMS_BY_NAME(NULL,NULL,N'VIEW ANY DATABASE')",
        "SELECT TOP (4)",
        "@selected_id=@P1",
        "RTRIM(object_name) LIKE N'%:Databases'",
        "RTRIM(instance_name)",
        "DATABASEPROPERTYEX(DB_NAME(),N'Updateability')",
    ] {
        assert!(sql.contains(required), "{required}");
    }
    for forbidden in [
        // `Shop_Archive` is another database than `Shop`, and its counters have another name.
        "DATALENGTH(@selected_name)",
        "GRANT ",
        "ALTER ",
        "CREATE ",
        "USE ",
        "_Total",
        "DB_ID(instance_name)",
        "COUNT(*) FROM sys.dm_os_performance_counters",
    ] {
        assert!(!sql.contains(forbidden), "{forbidden}");
    }
    assert_eq!(sql.matches("SYSUTCDATETIME()").count(), 1);
    assert_eq!(sql.matches("DATABASEPROPERTYEX").count(), 1);
    assert!(
        !counter_query(CounterRead::Shared).contains("catalog_matches"),
        "shared _Total selection keeps its original query"
    );
}

#[tokio::test]
async fn the_published_database_reference_can_only_be_reopened_for_its_original_scope() {
    use crate::dataset::MssqlDataset;
    use crate::{
        publication_references::{prepare_operational, restore_operational},
        read_sources::resources::PERFORMANCE_COUNTERS,
        test_support::saved::{Fact, Source},
    };
    use culprit_protocol::{
        ObservedSample, ObservedSourceId,
        own_rows::SharedBody,
        saved_report::{ReadBody, ReadRow},
    };
    use serde_json::json;

    let owner = owner().await;
    let mut reader = Reader::new(vec![Ok(frames())]);
    let sample = read_current(&mut reader, 3, &owner).await.unwrap().sample;
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    let name = PERFORMANCE_COUNTERS.id;
    let source = Source::new(owner.completed(&owner).unwrap(), MssqlDataset::DatabasePerformanceCounters, name, 1)
        .scoped(Fact::DatabasePerformanceCountersScope {
            native_database: Box::new(sample.identity.clone()),
            database_writable: true,
        });
    let observed = ObservedSourceId::new(name);
    let key = sample.key().unwrap();
    let row = ReadRow::<Fact> {
        sample: ObservedSample::plain(&observed, &key, MeasurementScope::Database),
        body: ReadBody::Shared(SharedBody::Counters(&sample)),
        receipt: None,
    };
    let mut document = json!({"record":{"data":{"body":{"data":&sample}}}});
    prepare_operational(&row, &mut document).unwrap();
    let details = &mut document["record"]["data"]["body"]["data"];
    assert_eq!(details["identity"], json!({"key":key}));
    let mut tampered = details.clone();
    tampered["identity"]["key"] = json!("foreign");
    assert!(restore_operational(&source, "counter-set", &mut tampered).is_err());
    restore_operational(&source, "other", details).unwrap();
    assert_eq!(details["identity"], json!({"key":key}));
    restore_operational(&source, "counter-set", details).unwrap();
    assert_eq!(details["identity"], json!(sample.identity));
}
