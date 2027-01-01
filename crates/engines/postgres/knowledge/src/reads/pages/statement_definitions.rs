//! The texts of the statements of a database.
use super::statement_counters;
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::scripted::Answers;
use crate::{
    family::{declared::Recipe, rights::ALL_STATS},
    instance::{Metadata, MetadataCatalogs},
    own_scans::DatabaseAnalysis,
    paged_capture::{PageRow, STATEMENTS},
    reads::{
        PostgresDataset,
        declaration::{DeclaredRecipe, PagedRead, SINCE_14},
        native,
        page::{Answering, Form, NamesItsServer, Once, Page, only},
    },
};
use culprit_model::{Result, derived_diagnosis::EvidenceUse};
use culprit_protocol::{
    CollectionBudget, DatasetFields, RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
    text_query::Row,
};

pub struct StatementDefinitions;

impl DeclaredRecipe for StatementDefinitions {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("postgres.statement-definitions"),
        version: 3,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(
            "Nobody has measured what it costs on a busy server. An operator can approve and schedule it.",
        ),
        on_standby: OnStandby::Answers,
        sources: &[STATEMENTS],
        // The server writes the file with all texts to its memory for `pg_stat_statements(true)`. No SQL `LIMIT` and no check
        // of the file's size bounds that, so no safety policy covers this read. This limit bounds the session and the answer.
        limit: CollectionBudget {
            total_bytes: 16 * 1024 * 1024,
            max_sql_bytes: 16 * 1024,
            max_queries: 6,
            ..statement_counters::LIMIT
        },
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures);
    #[cfg(any(test, feature = "native-test-support"))]
    fn recorded(version: u32, _: bool) -> Answers {
        use culprit_protocol::declared_reads::test_support::CUSTOMER_VALUE;
        let text = format!("SELECT * FROM orders WHERE note = '{CUSTOMER_VALUE}'");
        let rows = statement_counters::recorded_rows(version, Some(&text));
        Answers::default().to([r#""pg_stat_statements"(true) s"#], rows)
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "identity": { "query_id": "6012345678901234567" } })
    }
}

impl PagedRead for StatementDefinitions {
    const DATASET: DatasetFields<PostgresDataset> = DatasetFields::StatementDefinitions;
    const PAGE: Page = Page {
        capture: "postgres-statement-definitions",
        catalogs: MetadataCatalogs::Statements,
        names_its_server: NamesItsServer::If(statement_counters::counts_completely),
        // The counters come from the same view.
        measured_like: Some(SINCE_14),
        is_of_its_server: true,
        needs_full_visibility: false,
        sources: |_| only(STATEMENTS),
        source_of: |row| matches!(row, PageRow::StatementDefinition(_)).then_some(STATEMENTS),
        is_whole: |_, _| true,
        same_server: Metadata::same_source,
        servers: crate::reads::page::one_text,
        form: Form::Once(Once {
            sql: |asked| {
                let bytes = asked.budget.max_sql_bytes as usize;
                native::statements::query(asked.server, true, None, asked.limit, bytes, asked.profile)
            },
            parameter: None,
            decode,
        }),
    };
}

fn decode(row: &Row, answering: &Answering<'_>) -> Result<PageRow> {
    let server = answering.server;
    let original = native::statements::definition(row, server)?;
    if answering.is_named {
        let observed_at = native::text(row, "observed_at")?;
        native::statements::validate_guarded_definition(original.identity(), &observed_at, server, Some(&server.at))?;
    }
    Ok(PageRow::StatementDefinition(original))
}
