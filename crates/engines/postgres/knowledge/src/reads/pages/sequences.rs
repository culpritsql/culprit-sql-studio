//! How far the sequences of a database have counted. [`native::sequences`](crate::reads::native::sequences) says how the
//! read gets their values without taking the server's places for locks.
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::scripted::{Answers, row};
use crate::{
    catalog_scan::SEQUENCES_SOURCE,
    family::{declared::Recipe, rights::SEQUENCES},
    instance::{Metadata, MetadataCatalogs},
    own_scans::DatabaseAnalysis,
    paged_capture::PageRow,
    reads::{
        PostgresDataset,
        declaration::{CATALOG, DeclaredRecipe, PagedRead},
        page::{Form, NamesItsServer, Page, one_text, only},
    },
};
use culprit_model::releases::Releases;
use culprit_protocol::{
    CollectionBudget, DatasetFields, RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

pub struct Sequences;

impl DeclaredRecipe for Sequences {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.sequences"),
        version: 2,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Releases::Every),
        on_standby: OnStandby::Answers,
        sources: &[SEQUENCES_SOURCE],
        // The list comes in one statement, which looks up the column of each sequence.
        limit: CollectionBudget { statement_timeout_ms: 5_000, ..CATALOG },
        rights: SEQUENCES,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Shared;
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(version: u32, _: bool) -> Answers {
        const RECORDED: [(&str, &str); 2] = [("17301", "public.orders_id_seq"), ("17302", "public.customers_id_seq")];
        let free = (version < 180_000).then_some("6400");
        let sequences = RECORDED.map(|(oid, name)| {
            row(&[
                ("sequence_oid", Some(oid)),
                ("database_oid", Some("16384")),
                ("name", Some(name)),
                ("step", Some("1")),
                ("min_value", Some("1")),
                ("max_value", Some("2147483647")),
                ("cycle", Some("f")),
                ("all_rows", Some("2")),
                ("free_places", free),
                ("shows_locks", Some("true")),
            ])
        });
        let values = RECORDED.map(|(oid, _)| {
            row(&[("sequence_oid", Some(oid)), ("current_value", Some("20411")), ("free_places", free)])
        });
        Answers::default()
            .to(["JOIN pg_catalog.pg_class c ON c.oid = s.seqrelid"], sequences)
            .to(["pg_get_sequence_data("], values.clone())
            .to(["pg_sequence_last_value("], values)
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "properties": { "name": "public.orders_id_seq", "current_value": "20411" } })
    }
}

impl PagedRead for Sequences {
    const DATASET: DatasetFields<PostgresDataset> = DatasetFields::Sequences;
    const PAGE: Page = Page {
        capture: "postgres-sequences",
        catalogs: MetadataCatalogs::Statements,
        names_its_server: NamesItsServer::Always,
        measured_like: None,
        is_of_its_server: false,
        needs_full_visibility: false,
        sources: |_| only(SEQUENCES_SOURCE),
        source_of: |row| matches!(row, PageRow::Sequence(_)).then_some(SEQUENCES_SOURCE),
        is_whole: |_, _| true,
        same_server: Metadata::same_source,
        servers: one_text,
        form: Form::Sequences,
    };
}
