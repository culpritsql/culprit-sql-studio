use culprit_mssql_host::native::ReaderWork;
use culprit_protocol::SourceShutdown;
use culprit_protocol::provider_observation::ProviderReadGap;

use super::*;
use crate::ProviderReadObservation;
use culprit_protocol::provider_observation::{ProviderReadCoverage, ProviderReadDisposition, ProviderSetupAccounting};
use culprit_protocol::provider_observation::{ProviderReadKind, ProviderReaderDisposition};

#[test]
fn catalog_change_binds_the_original_trigger_time_and_parent_table() {
    use culprit_mssql::catalog::{
        changes::{CatalogChange, CatalogChangeAction},
        objects::MssqlCatalogObject,
    };
    let change = CatalogChange {
        object: MssqlCatalogObject {
            identity: culprit_mssql_portable::plan::MssqlObjectIdentity {
                database_id: 7,
                object_id: 21,
                created_without_offset: "2020-01-01T04:00:00.0000000".into(),
            },
            schema: "dbo".into(),
            name: "OrderAudit".into(),
            native_type: "TR".into(),
            modified_without_offset: "2020-02-02T18:00:00.0000000".into(),
            parent_object_id: Some(19),
            parent_schema: Some("sales".into()),
            parent_name: Some("Orders".into()),
        },
        action: CatalogChangeAction::Changed,
        at: "2020-02-02T15:00:00Z".into(),
    };
    let event = ChangeEvent::from_catalog_change(change.into_event());
    assert_eq!(event.id, "code:dbo.orderaudit:2020-02-02T15:00:00Z");
    assert_eq!(event.source, culprit_model::events::EventSource::Database);
    assert_eq!(event.action, Some(culprit_model::events::EventAction::Changed));
    assert_eq!(event.table, Some(culprit_model::events::EventTable::new("sales", "Orders")));
    assert_eq!(event.object.as_deref(), Some("OrderAudit"));
    assert_eq!(event.title.text(), "Trigger OrderAudit on sales.Orders was altered");
}

#[test]
fn separate_setup_and_source_checkpoints_follow_the_original_reader_settlement() {
    let engine =
        culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    for (measured, disposition) in [
        (true, ProviderReaderDisposition::Quiescent),
        (false, ProviderReaderDisposition::Quiescent),
        (true, ProviderReaderDisposition::Abandoned),
    ] {
        let read =
            ProviderReadObservation::begin("0123456789abcdef0123456789abcdef".into(), ProviderReadKind::Probe).unwrap();
        let operation = read.operation().unwrap();
        let context = operation.context();
        context.complete_reader_coverage();
        let observer = culprit_mssql_host::observe(&context).unwrap().reader_started(engine);
        let metrics =
            measured.then(|| culprit_read::ReadMetricsRecorder::with_grammar(engine.grammar()).snapshot().unwrap());
        let source = metrics.clone().map(|client| {
            culprit_mssql::resources::session_read::qualification::SourceReadMetrics { client, session: None }
        });
        (observer.checkpoint)(0, Some(ReaderWork { source, setup: Some((0, metrics)) }));
        if disposition == ProviderReaderDisposition::Quiescent {
            (observer.settle)(SourceShutdown::Quiescent);
        } else {
            drop(observer);
        }
        let _ =
            operation.source_finished(&Ok::<(), culprit_model::Error>(()), ProviderReadDisposition::NotStarted, Ok(()));
        let attempt = read.finish(Ok(()));
        let summary = attempt.acquisition().unwrap();
        assert!(summary.is_valid());
        let reader = &summary.readers[0];
        assert_eq!(reader.queries, Some(0));
        assert_eq!(reader.setup_queries, Some(0));
        assert_eq!(reader.setup_accounting, ProviderSetupAccounting::Separate);
        assert_eq!(reader.disposition, disposition);
        let expected = match (measured, disposition) {
            (false, _) => ProviderReadCoverage::Partial {
                gaps: vec![ProviderReadGap::MissingReaderSnapshot, ProviderReadGap::MissingSetupSnapshot],
            },
            (_, ProviderReaderDisposition::Abandoned) => {
                ProviderReadCoverage::Partial { gaps: vec![ProviderReadGap::ReaderAbandoned] }
            }
            _ => ProviderReadCoverage::Complete,
        };
        assert_eq!(summary.coverage, expected);
    }
}
