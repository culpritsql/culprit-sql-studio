//! What the statements of a database cost, as `pg_stat_statements` counted it. Their text stays on the server.
#[cfg(any(test, feature = "native-test-support"))]
use crate::{
    family::scripted::{Answers, row},
    fixtures::scripted::{AT, COUNTED_SINCE},
    statements::shipped_catalog,
};
use crate::{
    family::{declared::Recipe, rights::ALL_STATS},
    instance::{Metadata, MetadataCatalogs, StatementCatalog},
    own_scans::DatabaseAnalysis,
    paged_capture::{POSTGRES_STATEMENT_COUNTERS_SOURCE, PageRow, STATEMENTS},
    reads::{
        PostgresDataset,
        declaration::{DeclaredRecipe, PagedRead, SINCE_14, TELEMETRY},
        native::{memory::Access, statements::validate_guarded_counters},
        page::{Form, NamesItsServer, Page, only},
    },
};
use culprit_check_kit::statement_changes::MAX_LISTED;
use culprit_model::Result;
use culprit_protocol::{
    CollectionBudget, DatasetFields, RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

/// The session's own setup, two database and member bounds, a survey on a server that can have more statements than the
/// read lists, and one read of the counters without their text.
pub(super) const LIMIT: CollectionBudget = CollectionBudget {
    max_snapshot_rows: MAX_LISTED,
    page_rows: 500,
    page_bytes: 512 * 1024,
    total_bytes: 8 * 1024 * 1024,
    max_queries: 7,
    ..TELEMETRY
};

/// A server goes through all of its statements for every read of them, whatever a read lists. The documented default is
/// 5,000. The costs up to this limit are at `statement_selection`.
/// https://www.postgresql.org/docs/18/pgstatstatements.html#PGSTATSTATEMENTS-CONFIG-PARAMS
const MAX_NATIVE_ENTRIES: u32 = 100_000;

pub struct StatementCounters;

impl DeclaredRecipe for StatementCounters {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.statement-counters"),
        version: 5,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(SINCE_14),
        on_standby: OnStandby::Answers,
        sources: &[STATEMENTS],
        limit: LIMIT,
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Shared;
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(version: u32, _: bool) -> Answers {
        // It has room for more statements than the read lists, and it holds only these two.
        let few = row(&[("statements", Some("2")), ("observed_at", Some(AT))]);
        Answers::default()
            .to(["WITH k AS (", r#""pg_stat_statements"(false) s"#], [few])
            .to([r#""pg_stat_statements"(false) s"#], recorded_rows(version, None))
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "statements": [["6012345678901234567"]] })
    }
}

impl PagedRead for StatementCounters {
    const DATASET: DatasetFields<PostgresDataset> = DatasetFields::StatementCounters;
    const PAGE: Page = Page {
        capture: POSTGRES_STATEMENT_COUNTERS_SOURCE,
        catalogs: MetadataCatalogs::Statements,
        names_its_server: NamesItsServer::If(counts_completely),
        measured_like: None,
        is_of_its_server: true,
        needs_full_visibility: false,
        sources: |_| only(STATEMENTS),
        source_of: |row| match row {
            PageRow::StatementCounters(_) | PageRow::StatementPopulation(_) | PageRow::ShownStatements(_) => {
                Some(STATEMENTS)
            }
            _ => None,
        },
        is_whole: |_, _| true,
        same_server: Metadata::same_source,
        servers: with_an_older_extension,
        form: Form::StatementCounters,
    };
}

/// Only a server whose view is known completely names itself, also on a release that no approval covers.
pub(super) fn counts_completely(server: &Metadata) -> Result<()> {
    validate_guarded_counters(server, MAX_NATIVE_ENTRIES)
}

/// An upgraded server can still have a version of the extension that doesn't tell of its resets.
pub(super) fn with_an_older_extension(server: Metadata) -> Vec<(Metadata, Access)> {
    let statements = server.statements.clone().map(|extension| StatementCatalog { info: false, ..extension });
    let older = Metadata { statements, ..server.clone() };
    [server, older].map(|server| (server, Access::Unsupported)).into()
}

/// Two statements with the counters that this version has. Only a read of their texts asks for one.
#[cfg(any(test, feature = "native-test-support"))]
pub(super) fn recorded_rows(version: u32, text: Option<&str>) -> Vec<culprit_protocol::text_query::Row> {
    let columns = shipped_catalog(version).columns;
    let of = |query: &str| {
        let counters = columns.iter().map(|name| {
            let value = match name.as_str() {
                "userid" => "10",
                "dbid" => "16384",
                "queryid" => query,
                "toplevel" => "true",
                "min_exec_time" | "min_time" => "1",
                "mean_exec_time" | "mean_time" => "5",
                "max_exec_time" | "max_time" => "9",
                "stats_since" | "minmax_stats_since" => "2026-11-15T07:00:00Z",
                "query" => return (name.clone(), text.map(str::to_owned)),
                _ => "2",
            };
            (name.clone(), Some(value.to_owned()))
        });
        let own = [
            ("observed_at", Some(AT.to_owned())),
            ("all_reset", Some(COUNTED_SINCE.to_owned())),
            ("removals", Some("0".to_owned())),
            ("source_text_bytes", text.map(|text| text.len().to_string())),
        ];
        culprit_protocol::text_query::Row::from_fields(
            counters.chain(own.map(|(name, value)| (name.to_owned(), value))),
        )
    };
    ["-9223372036854775808", "6012345678901234567"].map(of).into()
}
