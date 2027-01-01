//! What the question about automatic tuning declares.
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    capture_recipes::{CaptureLimit, Reader, Selects, limits},
    dataset::{DatabaseAnalysis, MssqlDataset, PlainSubject, Unscoped, UnscopedRead},
    reads::{
        Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, MaskedText, OnStandby, OwnRead, ReadId, ReadRow,
        Recipe, Repeats, Shared, Texts, WithoutRights,
    },
    rights,
    safety::{Admission, DeclaredSql, Owner},
    workload_advice::{
        AutomaticTuningOption,
        capture::{FORCED_PLANS, QUERY_HINTS, TUNING_OPTIONS, TUNING_RECOMMENDATIONS, TuningEvidence},
        originals::{NativeForcedPlan, NativeQueryHint, NativeTuningRecommendation},
    },
};
use culprit_model::{MeasurementScope, Result};
use culprit_protocol::{
    DatasetFields, DefinitionContentKind, RecipePurpose, TelemetryStream, recipes::RecipeSubject, saved_scan::ScanUse,
};

/// What automatic tuning may do in a database and what it recommends, the plans that somebody forced, and the hints of
/// Query Store.
pub struct Tuning;

impl DeclaredRecipe for Tuning {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.tuning"),
        version: 7,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: &[],
        rights: rights::STATE,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(limits::query_tuning),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureDatabase, Owner::LocalDatabase]),
            statements: |_, _| Ok(super::native::templates()),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        super::native::fixture::recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "name": "FORCE_LAST_GOOD_PLAN", "desired": "ON", "actual": "OFF", "reason": "DISABLED" })
    }
}

impl OwnRead for Tuning {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Native(MssqlDataset::Tuning));
    const SOURCES: &'static [&'static str] =
        &[TUNING_OPTIONS.name, TUNING_RECOMMENDATIONS.name, FORCED_PLANS.name, QUERY_HINTS.name];
    const READER: Reader = Reader::QueryPlan;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for Tuning {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: &[TelemetryStream::TuningObservations],
        plain_subject: PlainSubject::Any,
        complete_without_scope: true,
        unscoped: Unscoped::Always(UnscopedRead::Standard),
        answered_by: None,
        read_by: ScanUse::Read(DatabaseAnalysis::Tuning),
    };
}

/// The archive keeps these rows as what a database says of its tuning, so all four have their key and their rule there.
macro_rules! tuning_rows {
    ($($row:ty = $evidence:ident, $texts:expr;)*) => { $(
        impl ReadRow for $row {
            const TEXTS: Texts<Self> = $texts;
            const SHARED: Shared = Shared::Never;
            const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
            fn key(&self) -> Result<String> {
                Ok(TuningEvidence::$evidence(self).key())
            }
            fn is_valid(&self) -> bool {
                TuningEvidence::$evidence(self).is_valid()
            }
        }
    )* };
}
tuning_rows! {
    AutomaticTuningOption = Option, Texts::None;
    NativeForcedPlan = ForcedPlan, Texts::None;
    NativeTuningRecommendation = Recommendation, Texts::Masked(&[MaskedText {
        kind: DefinitionContentKind::Script,
        at: "script",
        text: |advice| Some(&advice.script),
        mask: |advice, grammar| advice.redact_for_grammar(grammar),
    }]);
    NativeQueryHint = Hint, Texts::Masked(&[MaskedText {
        kind: DefinitionContentKind::Hint,
        at: "hint",
        text: |advice| Some(&advice.hint),
        mask: |advice, grammar| advice.redact_for_grammar(grammar),
    }]);
}
