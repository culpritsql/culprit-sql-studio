//! The counters of a whole server: its checkpoints, its log, its files and its shared memory.
use super::{
    operational::{self, source_of},
    statement_counters::with_an_older_extension,
};
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::scripted::Answers;
use crate::{
    family::{declared::Recipe, rights::ALL_STATS},
    instance::{Metadata, MetadataCatalogs},
    memory,
    operational::{ARCHIVER_SOURCE, STATEMENTS_INFO_SOURCE, Selection},
    own_scans::DatabaseAnalysis,
    reads::{
        PostgresDataset,
        declaration::{DeclaredRecipe, PagedRead, SHORT_LIST},
        native::memory::Access,
        page::{Form, NamesItsServer, Once, Page},
    },
};
use culprit_model::{SharedResourceKind::Instance, releases::Releases};
use culprit_protocol::{
    DatasetFields, RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

pub struct InstanceOperational;

impl DeclaredRecipe for InstanceOperational {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.instance-operational"),
        version: 1,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Shared(Instance)],
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Releases::Every),
        on_standby: OnStandby::Answers,
        sources: &[
            ARCHIVER_SOURCE,
            "pg_stat_bgwriter",
            STATEMENTS_INFO_SOURCE,
            "pg_stat_wal",
            memory::SOURCE_NAME,
            "pg_stat_io",
            "pg_stat_checkpointer",
        ],
        limit: SHORT_LIST,
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Read(DatabaseAnalysis::ServerCounters);
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(version: u32, _: bool) -> Answers {
        operational::recorded_of(Selection::Instance, version)
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "native_name": "archived_count", "value": { "value": "4211" } })
    }
}

impl PagedRead for InstanceOperational {
    const DATASET: DatasetFields<PostgresDataset> = DatasetFields::Operational;
    const PAGE: Page = Page {
        capture: "postgres-instance-state",
        catalogs: MetadataCatalogs::Statements,
        names_its_server: NamesItsServer::IsItself,
        measured_like: None,
        is_of_its_server: false,
        needs_full_visibility: false,
        sources: |server| operational::sources(Selection::Instance, server),
        source_of,
        is_whole: |_, _| true,
        same_server: Metadata::same_source,
        servers: |server| {
            let servers = with_an_older_extension(server).into_iter();
            let with =
                |server: Metadata| [Access::Available, Access::Restricted].map(|access| (server.clone(), access));
            servers.flat_map(|(server, _)| with(server)).collect()
        },
        form: Form::Once(Once {
            sql: |asked| operational::sql(Selection::Instance, asked),
            parameter: None,
            decode: |row, answering| operational::counters(Selection::Instance, row, answering),
        }),
    };
}
