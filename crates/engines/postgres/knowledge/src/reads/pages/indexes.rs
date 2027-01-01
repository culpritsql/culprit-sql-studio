//! The indexes of a database, and how often each one was used.
#[cfg(any(test, feature = "native-test-support"))]
use crate::{
    catalog_scan::TABLE_NUMBERS,
    family::scripted::{Answers, row},
};
use crate::{
    family::{declared::Recipe, rights::ALL_STATS},
    instance::{Metadata, MetadataCatalogs},
    own_scans::DatabaseAnalysis,
    paged_capture::{INDEXES, PageRow},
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

pub struct Indexes;

impl DeclaredRecipe for Indexes {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.indexes"),
        version: 4,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Releases::Every),
        on_standby: OnStandby::Answers,
        sources: &[INDEXES],
        limit: CATALOG,
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Shared;
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(_: u32, _: bool) -> Answers {
        let indexes = [index(17_101, "orders_pkey"), index(17_102, "orders_note")];
        Answers::default().to([TABLE_NUMBERS], [row(&[("table_oid", Some("17001"))])]).to(["AS index_oid"], indexes)
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "properties": { "index_name": "orders_note" } })
    }
}

impl PagedRead for Indexes {
    const DATASET: DatasetFields<PostgresDataset> = DatasetFields::Indexes;
    const PAGE: Page = Page {
        capture: "postgres-indexes",
        catalogs: MetadataCatalogs::Statements,
        names_its_server: NamesItsServer::Approved,
        measured_like: None,
        is_of_its_server: false,
        needs_full_visibility: false,
        sources: |_| only(INDEXES),
        source_of: |row| matches!(row, PageRow::Index(_)).then_some(INDEXES),
        is_whole: |_, _| true,
        same_server: Metadata::same_source,
        servers: one_text,
        form: Form::Relations(Kind::Indexes, |row, answering| {
            let database = answering.server.database_oid_string();
            let index = native::indexes::decode(row.clone(), Some(&database), answering.grammar)?;
            Ok(PageRow::Index(Box::new(index.native)))
        }),
    };
}

#[cfg(any(test, feature = "native-test-support"))]
fn index(oid: u32, name: &str) -> culprit_protocol::text_query::Row {
    let oid = oid.to_string();
    row(&[
        ("index_oid", Some(&oid)),
        ("table_oid", Some("17001")),
        ("schema_name", Some("public")),
        ("table_name", Some("orders")),
        ("index_name", Some(name)),
        ("kind", Some("btree")),
        ("indisunique", Some("t")),
        ("indisready", Some("t")),
        ("native_valid", Some("t")),
        ("native_keys", Some("1")),
        ("native_key_count", Some("1")),
        ("has_predicate", Some("f")),
        ("idx_scan", Some("310224")),
        ("estimated_bytes", Some("8192")),
        ("counted_since", Some(crate::fixtures::scripted::COUNTED_SINCE)),
        ("all_rows", Some("2")),
    ])
}
