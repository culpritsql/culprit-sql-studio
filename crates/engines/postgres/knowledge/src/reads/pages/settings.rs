//! The settings that a check or a report looks at.
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::{recorded, scripted::Answers};
use crate::{
    family::{declared::Recipe, rights::OPEN, settings::SOURCE},
    instance::{Metadata, MetadataCatalogs},
    own_scans::DatabaseAnalysis,
    paged_capture::PageRow,
    reads::{
        PostgresDataset,
        declaration::{DeclaredRecipe, PagedRead, TELEMETRY},
        native::settings::{capture_parameter, capture_query, capture_rows, decode},
        page::{Form, NamesItsServer, Once, Page, one_text, only},
    },
};
use culprit_model::releases::Releases;
use culprit_protocol::{
    CollectionBudget, DatasetFields, RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

pub struct Settings;

impl DeclaredRecipe for Settings {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.settings"),
        version: 3,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Releases::Every),
        on_standby: OnStandby::Answers,
        sources: &[SOURCE],
        // The session's own setup, two database and member bounds, and the selected settings.
        limit: CollectionBudget {
            max_snapshot_rows: capture_rows(),
            page_rows: capture_rows(),
            max_queries: 6,
            ..TELEMETRY
        },
        rights: OPEN,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Shared;
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(_: u32, _: bool) -> Answers {
        recorded::settings([("work_mem", "4096", Some("kB")), ("jit", "on", None)])
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "name": "work_mem", "unit": "kB" })
    }
}

impl PagedRead for Settings {
    const DATASET: DatasetFields<PostgresDataset> = DatasetFields::Settings;
    const PAGE: Page = Page {
        capture: "postgres-settings",
        catalogs: MetadataCatalogs::Statements,
        names_its_server: NamesItsServer::Approved,
        measured_like: None,
        is_of_its_server: false,
        needs_full_visibility: false,
        sources: |_| only(SOURCE),
        source_of: |row| matches!(row, PageRow::Setting(_)).then_some(SOURCE),
        is_whole: |_, _| true,
        same_server: Metadata::same_source,
        servers: one_text,
        form: Form::Once(Once {
            sql: |asked| Ok(capture_query(asked.limit)),
            parameter: Some(capture_parameter),
            decode: |row, _| Ok(PageRow::Setting(decode(row)?.into_observation(None)?)),
        }),
    };
}
