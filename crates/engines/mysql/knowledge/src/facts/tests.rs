use super::*;
use crate::{
    jobs::{MysqlEventCatalogLayout, MysqlEventSchedulerSetting},
    reads::sources::{CURRENT_REQUEST_WORK, NATIVE_FAILURES, SESSION_MEMORY},
    request_work::{MysqlCurrentRequestWork, MysqlStageObservation},
    session_memory::tests::observation,
};
use culprit_model::{ActivityKey, NativeActivityIdentity, identity::ActivityScopeBasis, plan::DefinitionPayload};
use culprit_protocol::SamplePayload;

type Fact = MysqlFact<(), (), ()>;

fn logged() -> Fact {
    Fact::MysqlErrorLog(Box::new(MysqlErrorLogObservation {
        position: 0,
        logged_at: "2020-01-01T01:02:03.000001Z".into(),
        thread_id: Some("12".into()),
        priority: "Error".into(),
        error_code: Some("MY-012519".into()),
        subsystem: Some("Server".into()),
        message: None,
    }))
}

fn request() -> Fact {
    let session = NativeActivityIdentity { id: "42".into(), generation: "73".into() };
    let request = NativeActivityIdentity { id: "91".into(), generation: "0".into() };
    let statement_identity = crate::activity::activity_statement_identity(&session, &request).unwrap();
    Fact::CurrentRequestWork(Box::new(MysqlCurrentRequestWorkObservation {
        observed_at: "2020-01-01T12:00:00.5Z".into(),
        actor: ActivityKey { session, request: Some(request), transaction: None },
        database: "sample".into(),
        scope: ActivityScopeBasis::RequestDatabase,
        statement_identity,
        statement: DefinitionPayload::sql_with_grammar(
            "SELECT value FROM sample.items",
            culprit_mysql_portable::PROFILE.grammar(),
        ),
        work: Box::new(MysqlCurrentRequestWork {
            thread_id: "73".into(),
            statement_event_id: "91".into(),
            timer_start_ps: "0".into(),
            timer_wait_ps: None,
            rows_examined: None,
            rows_sent: None,
            created_tmp_tables: None,
            created_tmp_disk_tables: None,
            sort_merge_passes: None,
            stage: MysqlStageObservation::NotObserved,
        }),
    }))
}

/// The archive finds a row by its source. A row that holds together can still be one of another read.
#[test]
fn a_row_is_saved_only_from_the_source_of_its_own_read() {
    let memory = Fact::SessionMemory(Box::new(observation("native-thread-1")));
    for (row, source) in [(logged(), NATIVE_FAILURES), (request(), CURRENT_REQUEST_WORK), (memory, SESSION_MEMORY)] {
        assert!(row.valid_sample_from(source.name), "{}", source.name);
        assert!(!row.valid_sample_from("another read"), "{} from another read", source.name);
    }
}

#[test]
fn a_row_says_what_it_is_about_and_a_scope_is_no_row() {
    let scope = Fact::MysqlEventsScope {
        metadata: Box::new(MysqlEventsMetadata {
            scheduler_setting: Some(MysqlEventSchedulerSetting::Off),
            scheduler_observed_at: "2026-01-02T03:04:00Z".into(),
            database_event_visibility: true,
            layout: MysqlEventCatalogLayout::Available,
            session_time_zone: Some("+00:00".into()),
            database_writable: true,
        }),
    };
    assert_eq!(logged().sample_scope(), MeasurementScope::Server);
    assert_eq!(request().sample_scope(), MeasurementScope::Database);
    assert_eq!(scope.sample_scope(), MeasurementScope::Unknown);
}
