//! The statements of a node: what each has done since the node counts, and its text. Both reads ask the same extension, and
//! its columns depend on the server.
#[cfg(any(test, feature = "native-test-support"))]
use super::recorded;
use super::{
    NOT_MEASURED,
    declaration::{DeclaredRecipe, Form, FormedRead, PAGES, TELEMETRY},
    native::statements::Layout,
    paged::Pages,
};
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::scripted::{Answers, row};
use crate::{
    family::{declared::Recipe, rights::ALL_STATS},
    own_scans::NodeAnalysis,
    probe::Probe,
    statements::{RELATION_COLUMNS_SQL, SOURCE, TRUSTED_EXTENSION_FUNCTION_SQL},
};
use culprit_check_kit::statement_changes::{MAX_LISTED, listed_within};
use culprit_model::{Result, derived_diagnosis::EvidenceUse, releases::Releases};
use culprit_protocol::{
    CollectionBudget, RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};
use culprit_yugabyte_portable::PROFILE;

/// Every node keeps its own statements, and only the most expensive ones of a full node fit into a capture. The session's
/// own setup, two two-query identity bounds, the extension's form and columns, a survey and one read of the counters.
///
/// On a node of 2026.1 with 4,800 statements, a read costs 0.5 s of CPU, and most of that is the new session. The longest of
/// its statements took 0.22 s.
const LIMIT: CollectionBudget = CollectionBudget { max_snapshot_rows: MAX_LISTED, max_queries: 9, ..TELEMETRY };

pub struct StatementCounters;

impl DeclaredRecipe for StatementCounters {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("yugabyte.statement-counters"),
        version: 6,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::WithoutNumbers(
            Releases::Every,
            "One statement took up to 705 ms on 2025.2 and 443 on 2026.1 beside work that kept 95 to 97 % of the \
             processors busy, and never more than 95 otherwise.",
        ),
        on_standby: OnStandby::Answers,
        sources: &[SOURCE],
        limit: LIMIT,
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<NodeAnalysis> = ScanUse::Shared;

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        let work = ["w0", "w1", "w2", "w3", "w4", "calls", "rows", "total_exec_time"].map(|name| (name, Some("1")));
        let survey = |statements| {
            row(&[&work[..], &[("statements", Some(statements)), ("observed_at", Some(recorded::NOW))]].concat())
        };
        // On a node with more statements than a read lists, only those with the most work get a place.
        [survey("2"), survey("5001")]
            .map(|survey| {
                extension().to(["WITH k AS "], [survey]).to(["total_exec_time"], [counted("-42"), counted("43")])
            })
            .into()
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({"statements": 5001, "scope": "node"})
    }
}

impl FormedRead for StatementCounters {
    const FORM: Form = Form::Pages(Pages::Counters);

    fn statements(limit: &CollectionBudget, server: &Probe) -> Result<Vec<String>> {
        let layout = Layout::known(server)?;
        let listed = layout.0.declared_condition()?;
        let mut statements = of_the_extension();
        statements.push(layout.survey(server, listed_within(limit)));
        for listed in [Some(listed.as_str()), None] {
            statements.push(Pages::Counters.of_statements(&layout, server, listed, limit, PROFILE.grammar())?);
        }
        Ok(statements)
    }
}

pub struct StatementDefinitions;

impl DeclaredRecipe for StatementDefinitions {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("yugabyte.statement-definitions"),
        version: 2,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(NOT_MEASURED),
        on_standby: OnStandby::Answers,
        sources: &[SOURCE],
        limit: PAGES,
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<NodeAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures);

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        let text = recorded::statement();
        let bytes = text.len().to_string();
        let statement = |id| {
            row(&[
                ("queryid", Some(id)),
                ("dbid", Some(recorded::DATABASE)),
                ("userid", Some("10")),
                ("toplevel", Some("true")),
                ("sql", Some(&text)),
                ("source_text_bytes", Some(&bytes)),
            ])
        };
        vec![extension().to(["AS source_text_bytes"], [statement("-42"), statement("43")])]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({"identity": {"query_id": "43"}})
    }
}

impl FormedRead for StatementDefinitions {
    const FORM: Form = Form::Pages(Pages::Definitions);

    fn statements(limit: &CollectionBudget, server: &Probe) -> Result<Vec<String>> {
        let layout = Layout::known(server)?;
        let mut statements = of_the_extension();
        statements.push(Pages::Definitions.of_statements(&layout, server, None, limit, PROFILE.grammar())?);
        Ok(statements)
    }
}

/// Whether the function is the one of the extension, and which columns it has on this server.
fn of_the_extension() -> Vec<String> {
    vec![TRUSTED_EXTENSION_FUNCTION_SQL.into(), RELATION_COLUMNS_SQL.into()]
}

#[cfg(any(test, feature = "native-test-support"))]
fn extension() -> Answers {
    let columns = crate::statements::known_columns();
    Answers::default()
        .to([TRUSTED_EXTENSION_FUNCTION_SQL], [row(&[("trusted", Some("t"))])])
        .to([RELATION_COLUMNS_SQL], columns.iter().map(|name| row(&[("attname", Some(name))])))
}

#[cfg(any(test, feature = "native-test-support"))]
fn counted(id: &str) -> culprit_protocol::text_query::Row {
    let named = [
        ("queryid", id),
        ("dbid", recorded::DATABASE),
        ("userid", "10"),
        ("toplevel", "true"),
        ("observed_at", recorded::NOW),
        ("calls", "7"),
        ("rows", "4"),
        ("total_exec_time", "0.5"),
        (crate::statements::BLOCK_BYTES, "8192"),
    ];
    let columns = crate::statements::known_columns();
    // The text has a read of its own.
    let others = columns.iter().filter(|name| *name != "query" && !named.iter().any(|(known, _)| known == name));
    let fields = named.into_iter().chain(others.map(|name| (name.as_str(), "3")));
    row(&fields.map(|(name, value)| (name, Some(value))).collect::<Vec<_>>())
}
