//! What the question about one entry of the plan cache declares.
use super::{bounded_budget, sql};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    capture_recipes::{CaptureLimit, Reader, Selects},
    dataset::{DatabaseAnalysis, PlainSubject, SAMPLES, Unscoped},
    focused_recipe::MssqlFocusedRecipeKind,
    local_source::Detail,
    plan_cache::{memory::MssqlCacheEntryMemory, reads::relational_inputs::sql::VERIFY},
    platform::ENGINE_EDITION_AZURE_SQL_DATABASE,
    read_sources::query_store::CACHE_ENTRY_MEMORY,
    reads::{
        Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, NestedTexts, ONLY_AZURE, OnStandby, OwnRead, ReadId,
        ReadRow, Recipe, Repeats, Shared, Texts, WithoutRights,
    },
    rights,
    safety::{Admission, DeclaredSql},
};
use culprit_model::{MeasurementScope, Result, derived_diagnosis::EvidenceUse};
use culprit_protocol::{DefinitionContentKind::Sql, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};

/// How much memory a whole cache entry has, and what tells it from the others with the same text.
pub struct CacheEntryMemory;

impl DeclaredRecipe for CacheEntryMemory {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.cache-entry-memory"),
        version: 3,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: &[ENGINE_EDITION_AZURE_SQL_DATABASE],
        rights: rights::AZURE_SERVER_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(bounded_budget),
        cost: Cost::ApprovedUnmeasured(ONLY_AZURE),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::Azure(Detail::Authority),
            statements: |_, _| Ok(vec![sql::selected(), VERIFY.to_owned()]),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        super::fixture::recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "cache_object_type": "Compiled Plan", "object_type": "Proc", "size_bytes": "32768" })
    }
}

impl OwnRead for CacheEntryMemory {
    const SELECTS: Selects = Selects::Focused(MssqlFocusedRecipeKind::CacheEntryMemory);
    const SOURCES: &'static [&'static str] = &[CACHE_ENTRY_MEMORY.id];
    const READER: Reader = Reader::CacheEntryMemory;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for CacheEntryMemory {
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

impl ReadRow for MssqlCacheEntryMemory {
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &["statements/*/statement"],
        asked: &[],
        record: |entry, fields| {
            for (index, statement) in entry.statements.iter().enumerate() {
                fields.add(Sql, format!("statements/{index}/statement"), &statement.statement);
            }
        },
        mask: |entry, grammar| entry.redact(grammar),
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
