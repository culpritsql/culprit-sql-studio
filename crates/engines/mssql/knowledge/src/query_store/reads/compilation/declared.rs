//! What the question about compiled queries declares.
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    capture_recipes::{CaptureLimit, Reader, Selects},
    dataset::{DatabaseAnalysis, MssqlDataset, PlainSubject, SAMPLES, Unscoped, UnscopedRead},
    query_store::{
        compilation::MssqlQueryCompilation,
        reads::{
            compilation::{RECORDING_SQL, bounded_budget},
            costs,
        },
    },
    read_sources::query_store::QUERY_COMPILATION,
    reads::{
        Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, NestedTexts, OnStandby, OwnRead, ReadId, ReadRow,
        Recipe, Repeats, Shared, Texts, WithoutRights,
    },
    rights,
    safety::{Admission, DeclaredSql, Owner},
    source_read::logical::LogicalRead,
};
use culprit_model::{MeasurementScope, Result};
use culprit_protocol::{
    DatasetFields, DefinitionContentKind::Sql, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse,
};

/// How often Query Store saw its queries compiled, and what that took. An export has the first queries, a wait to compile
/// asks for the heaviest ones of the last hour, and a failed run for its own.
pub struct QueryCompilation;

impl DeclaredRecipe for QueryCompilation {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.query-compilation"),
        version: 9,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Inclusive(bounded_budget),
        cost: Cost::ApprovedUnmeasured(
            "a small server gave it 4.7 MB of query memory, and from about 5 MB on it would wait behind everybody else",
        ),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureDatabase, Owner::AzureEndpoint, Owner::LocalDatabase]),
            statements: |_, _| {
                Ok(vec![
                    costs::compilation_sql(),
                    costs::compilation_snapshot_sql(),
                    costs::heaviest_compilations_sql(),
                    RECORDING_SQL.to_owned(),
                ])
            },
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        super::fixture::recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "compilations": "9007199254740993", "average_duration_us": 1500.5 })
    }
}

impl OwnRead for QueryCompilation {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Native(MssqlDataset::QueryCompilation));
    const SOURCES: &'static [&'static str] = &[QUERY_COMPILATION.id];
    const READER: Reader = Reader::Logical(LogicalRead::QueryCompilation);
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for QueryCompilation {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: SAMPLES,
        plain_subject: PlainSubject::Any,
        complete_without_scope: true,
        unscoped: Unscoped::Always(UnscopedRead::NativeMeasurement),
        answered_by: None,
        // It counts finished compilations. How many requests wait to compile is in the activity captures, and those open
        // an incident for it.
        read_by: ScanUse::Read(DatabaseAnalysis::Compilations),
    };
}

impl ReadRow for MssqlQueryCompilation {
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &[],
        // The text comes from another read of Query Store.
        asked: &["statement"],
        record: |query, fields| fields.add(Sql, "statement", &query.statement),
        mask: |query, grammar| {
            query.statement.redact_for_grammar(grammar);
        },
    });
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        self.key()
    }
    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}
