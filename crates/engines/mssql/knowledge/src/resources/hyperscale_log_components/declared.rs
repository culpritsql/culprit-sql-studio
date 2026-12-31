//! What the question about the components of the log rate declares.
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    capture_recipes::{CaptureLimit, Reader, Selects},
    dataset::{DatabaseAnalysis, MssqlDataset, PlainSubject, SAMPLES, Unscoped, UnscopedRead},
    platform::ENGINE_EDITION_AZURE_SQL_DATABASE,
    reads::{
        Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, Hidden, Lacking, OnStandby, OwnRead, PartWithRights,
        ReadId, ReadRow, Recipe, Repeats, Shared, Texts, WithoutRights,
    },
    resources::hyperscale_log_components::{
        HYPERSCALE_LOG_COMPONENTS_SOURCE, HyperscaleLogComponent, LAYOUT, bounded_budget, components_sql,
    },
    rights,
    safety::{Admission, DeclaredSql, Owner},
    source_read::logical::LogicalRead,
};
use culprit_model::{MeasurementScope, Result, catalog_key, derived_diagnosis::EvidenceUse};
use culprit_protocol::{DatasetFields, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};

/// How much log each part of a Hyperscale database lets its primary replica write now.
pub struct HyperscaleLogComponents;

impl DeclaredRecipe for HyperscaleLogComponents {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.hyperscale-log-components"),
        version: 5,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: &[ENGINE_EDITION_AZURE_SQL_DATABASE],
        rights: rights::AZURE_STATE,
        without_rights: WithoutRights::Refused,
        parts: &[PartWithRights {
            rights: rights::SERVER_START,
            hides: &[Hidden::ServerStart],
            lacks: &[Lacking::ServerOf(HYPERSCALE_LOG_COMPONENTS_SOURCE)],
        }],
        limit: CaptureLimit::Source(bounded_budget),
        cost: Cost::UnmeasuredButWritesNoLog("only Hyperscale on Azure SQL Database answers it"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Nothing(catalog_key!("view.hyperscale_log_components.primary_only")),
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureEndpoint]),
            statements: |_, _| Ok(vec![LAYOUT.to_owned(), components_sql(true), components_sql(false)]),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        super::fixture::recordings()
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({
            "component_id": "00000001-2222-3333-4444-555555555555",
            "catchup_distance_bytes": "9223372036854775807",
        })
    }
}

impl OwnRead for HyperscaleLogComponents {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Native(MssqlDataset::HyperscaleLogComponents));
    const SOURCES: &'static [&'static str] = &[HYPERSCALE_LOG_COMPONENTS_SOURCE];
    const READER: Reader = Reader::Logical(LogicalRead::HyperscaleLogComponents);
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for HyperscaleLogComponents {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: SAMPLES,
        plain_subject: PlainSubject::Database,
        complete_without_scope: true,
        unscoped: Unscoped::Always(UnscopedRead::NativeMeasurement),
        answered_by: None,
        read_by: ScanUse::<DatabaseAnalysis>::EvidenceOnly(EvidenceUse::Report),
    };
}

impl ReadRow for HyperscaleLogComponent {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        self.key()
    }
    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}
