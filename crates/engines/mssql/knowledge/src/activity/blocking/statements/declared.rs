//! What the question about the statements of a chain declares.
use super::SOURCE;
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::held::telemetry::blocking_statements::budget,
    capture_recipes::{CaptureLimit, Most::AtMost, Reader, Selects, Uses},
    dataset::{DatabaseAnalysis, PlainSubject, SAMPLES, Unscoped},
    focused_recipe::MssqlFocusedRecipeKind,
    local_source::Detail,
    platform::CATALOG_EDITIONS,
    reads::{
        Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, OnStandby, OwnRead, ReadId, Recipe, Repeats,
        WithoutRights,
    },
    rights,
    safety::{Admission, DeclaredSql, activity::load_and_final_proof},
    statement_texts::client_query,
};
use culprit_model::{SharedResourceKind, derived_diagnosis::EvidenceUse};
use culprit_protocol::{RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};

/// The statements that the waiter and its blockers ran when a poll saw them.
pub struct ChainStatements;

impl DeclaredRecipe for ChainStatements {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.blocking-statements"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database, RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: CATALOG_EDITIONS,
        rights: rights::ONE_RUN,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(budget),
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(607),
            log_writes: AtMost(0),
            memory_grants: AtMost(1_456),
            at_high_cpu: None,
            at_busy_disk: None,
        }),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Authority),
            statements: |_, _| Ok(statements()),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        crate::activity::reads::held::blocking::fixture::recorded_statements()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({
            "asked": { "members": [{ "key": { "session": { "id": "55" } }, "query_hash": "0123456789ABCDEF" }] },
        })
    }
}

fn statements() -> Vec<String> {
    let mut statements = Vec::from(load_and_final_proof(Detail::Authority));
    statements.push(client_query());
    statements
}

impl OwnRead for ChainStatements {
    const SELECTS: Selects = Selects::Focused(MssqlFocusedRecipeKind::BlockingStatements);
    const SOURCES: &'static [&'static str] = &[SOURCE];
    const READER: Reader = Reader::BlockingStatements;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for ChainStatements {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: SAMPLES,
        plain_subject: PlainSubject::Nobody,
        complete_without_scope: false,
        unscoped: Unscoped::NeedsInput,
        answered_by: None,
        read_by: ScanUse::<DatabaseAnalysis>::EvidenceOnly(EvidenceUse::Incidents),
    };
}
