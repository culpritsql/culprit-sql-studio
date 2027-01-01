//! The tables of a database, their sizes and what their counters say.
#[cfg(any(test, feature = "native-test-support"))]
use crate::{
    catalog_scan::TABLE_NUMBERS,
    family::scripted::{Answers, row},
};
use crate::{
    family::{declared::Recipe, rights::OPEN},
    instance::{Metadata, MetadataCatalogs},
    own_scans::DatabaseAnalysis,
    paged_capture::{PageRow, TABLES},
    reads::{
        PostgresDataset,
        declaration::{CATALOG, DeclaredRecipe, PagedRead},
        native,
        page::{Form, NamesItsServer, Page, one_text, only},
        paged::relation_list::Kind,
    },
};
use culprit_model::releases::Releases;
use culprit_protocol::{
    DatasetFields, RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

pub struct Tables;

impl DeclaredRecipe for Tables {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.tables"),
        version: 4,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Releases::Every),
        on_standby: OnStandby::Answers,
        sources: &[TABLES],
        limit: CATALOG,
        rights: OPEN,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Shared;
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(_: u32, _: bool) -> Answers {
        let numbers = ["17001", "17002"].map(|oid| row(&[("table_oid", Some(oid))]));
        let tables = [table(17_001, "orders"), table(17_002, "customers")];
        Answers::default().to([TABLE_NUMBERS], numbers).to(["AS size_basis"], tables)
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "properties": { "table_name": "customers" } })
    }
}

impl PagedRead for Tables {
    const DATASET: DatasetFields<PostgresDataset> = DatasetFields::Tables;
    const PAGE: Page = Page {
        capture: "postgres-tables",
        catalogs: MetadataCatalogs::Statements,
        names_its_server: NamesItsServer::Approved,
        measured_like: None,
        is_of_its_server: false,
        needs_full_visibility: false,
        sources: |_| only(TABLES),
        source_of: |row| matches!(row, PageRow::Table(_)).then_some(TABLES),
        is_whole: |_, _| true,
        same_server: Metadata::same_source,
        servers: one_text,
        form: Form::Relations(Kind::Tables, |row, answering| {
            Ok(PageRow::Table(native::relations::table(row, &answering.server.database_oid_string())?))
        }),
    };
}

#[cfg(any(test, feature = "native-test-support"))]
fn table(oid: u32, name: &str) -> culprit_protocol::text_query::Row {
    let oid = oid.to_string();
    let stats = serde_json::json!({
        "seq_scan": 12, "seq_tup_read": 48_000, "idx_scan": 310_224, "n_tup_ins": 20_411, "n_live_tup": 4_000,
        "n_dead_tup": 311, "vacuum_count": 0,
    });
    row(&[
        ("relation_id", Some(&oid)),
        ("schema_name", Some("public")),
        ("table_name", Some(name)),
        ("relation_kind", Some("r")),
        ("rows", Some("4000")),
        ("total_bytes", Some("81920")),
        ("has_pk", Some("t")),
        ("xid_age", Some("1204331")),
        ("size_basis", Some("catalog-estimate")),
        ("native_stats", Some(&stats.to_string())),
        ("all_rows", Some("2")),
    ])
}
