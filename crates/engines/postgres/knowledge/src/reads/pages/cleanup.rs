//! What holds back the cleanup of old row versions: sessions, slots and prepared transactions.
#[cfg(any(test, feature = "native-test-support"))]
use crate::{
    family::scripted::Answers,
    fixtures::{
        replication_rows::native_row,
        scripted::{AT, BACKEND, REQUEST},
    },
};
use crate::{
    family::{declared::Recipe, rights::ALL_STATS},
    instance::{Metadata, MetadataCatalogs},
    own_scans::DatabaseAnalysis,
    paged_capture::{POSTGRES_CLEANUP_SOURCE, PageRow},
    reads::{
        OwnPageRow, PostgresDataset,
        declaration::{DeclaredRecipe, PagedRead, SHORT_LIST},
        native,
        page::{Answering, Form, NamesItsServer, Once, Page, on_primary_and_standby},
    },
    retention::{MAX_RETENTION_HOLDERS, RetentionCoverage, read, read::Kind},
};
use culprit_model::{Result, catalog_key, releases::Releases};
use culprit_protocol::{
    CollectionBudget, DatasetFields, RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
    text_query::Row,
};

pub struct Cleanup;

impl DeclaredRecipe for Cleanup {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.cleanup"),
        version: 2,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Releases::Every),
        // A standby doesn't know which of its sessions hold back the primary.
        on_standby: OnStandby::WithoutAPart(catalog_key!("view.cleanup.limit.source_partial")),
        sources: &[RetentionCoverage::SOURCE, Kind::Session.source(), Kind::Slot.source(), Kind::Prepared.source()],
        // The row that says what the read covers, and as many holders as one answer can have.
        limit: CollectionBudget { max_snapshot_rows: MAX_RETENTION_HOLDERS as u32 + 1, ..SHORT_LIST },
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Read(DatabaseAnalysis::Cleanup);
    /// What the read covers, a session with an open transaction, and a slot that nobody reads from.
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(_: u32, standby: bool) -> Answers {
        let session = serde_json::json!({
            "native_id": "4711", "name": "4711", "observed_at": AT, "backend_start": BACKEND,
            "transaction_start": REQUEST, "query_start": REQUEST, "database_oid": "16384", "database": "shop",
            "native_scope": "database", "data_xmin": "88112", "data_xmin_age": "20114", "seconds": "3600.000000",
            "program": "nightly-report", "username": "report", "host": "10.0.0.9", "state": "idle in transaction",
        });
        let slot = serde_json::json!({
            "native_id": "orders_feed", "name": "orders_feed", "observed_at": AT, "native_scope": "server",
            "catalog_xmin": "88100", "catalog_xmin_age": "20126", "active": false, "database": "shop",
        });
        let covers = serde_json::to_value(read::coverage(standby)).unwrap();
        Answers::default().to(
            [") cleanup_holders "],
            [
                native_row(RetentionCoverage::SOURCE, "", covers),
                native_row(Kind::Session.source(), "", session),
                native_row(Kind::Slot.source(), "", slot),
            ],
        )
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "name": "orders_feed" })
    }
}

impl PagedRead for Cleanup {
    const DATASET: DatasetFields<PostgresDataset> = DatasetFields::Cleanup;
    const PAGE: Page = Page {
        capture: POSTGRES_CLEANUP_SOURCE,
        catalogs: MetadataCatalogs::Statements,
        names_its_server: NamesItsServer::Always,
        measured_like: None,
        is_of_its_server: false,
        needs_full_visibility: true,
        sources: |_| read::sources(),
        source_of: |row| match row {
            PageRow::Own(OwnPageRow::Retention(holder)) => Some(&holder.source),
            PageRow::Own(OwnPageRow::RetentionCoverage(_)) => Some(RetentionCoverage::SOURCE),
            _ => None,
        },
        is_whole: read::scope_complete,
        same_server: Metadata::same_source,
        servers: on_primary_and_standby,
        form: Form::Once(Once {
            sql: |asked| read::capture_query(asked.server.version, asked.server.standby, asked.limit),
            parameter: None,
            decode,
        }),
    };
}

fn decode(row: &Row, answering: &Answering<'_>) -> Result<PageRow> {
    Ok(PageRow::Own(if native::text(row, "native_source")? == RetentionCoverage::SOURCE {
        OwnPageRow::RetentionCoverage(Box::new(read::decode_coverage(row, answering.server.standby)?))
    } else {
        OwnPageRow::Retention(Box::new(read::decode(row)?))
    }))
}
