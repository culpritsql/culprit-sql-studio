use super::MssqlCatalogObject;
use crate::capture_recipes::{CaptureLimit, Most::AtMost, Uses, limits};
use crate::catalog::EDITIONS;
use crate::catalog::reads::capture::{CatalogRecipe, ObjectsOf, statements};
use crate::catalog::sql::{CatalogWindow, ObjectSelection, objects};
use crate::dataset::DatabaseAnalysis;
use crate::reads::{
    Cost, DatasetRead, DeclaredRecipe, OnStandby, Process, ReadId, ReadRow, Recipe, Repeats, Saved, Shared, Texts,
    WithoutRights,
};
use crate::row::{NativeRow, RowError};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::{read_sources, rights};
use culprit_model::{GrammarProfile, MeasurementScope, Result, derived_diagnosis::EvidenceUse};
use culprit_protocol::{CollectionBudget, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse};
#[cfg(any(test, feature = "native-test-support"))]
use {crate::catalog::reads::capture::fixture::recording, crate::reads::Answers};

/// The name and the type of every object, so that other captures can say what a number stands for.
pub struct Objects;

impl DeclaredRecipe for Objects {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.objects"),
        version: 4,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: EDITIONS,
        rights: rights::STATE_AND_DEFINITION,
        without_rights: WithoutRights::ObjectsHidden,
        parts: &[],
        limit: CaptureLimit::List(limits::catalog_list),
        // The highest number of the measured releases, at any size.
        cost: Cost::Measured(Uses {
            workers: AtMost(1),
            data_reads: AtMost(0),
            log_writes: AtMost(0),
            memory_grants: AtMost(0),
            ..Uses::UNMEASURED
        }),
        repeats: Repeats::AsForEveryEngine,
        on_standby: OnStandby::Answers,
        builtin_safety: true,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::AzureDatabase, Owner::LocalDatabase]),
            statements: |_, budget| Ok(statements::<Self>(budget)),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![recording(super::fixture::row())]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "name": "orders", "native_type": "U", "identity": { "object_id": 100 } })
    }
}

impl DatasetRead for Objects {
    type Row = MssqlCatalogObject;
    const SAVED: Saved = Saved {
        source: read_sources::catalog::OBJECTS.id,
        capture: "object-metadata-state",
        process: Process::IfKnown,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures);
}

impl ReadRow for MssqlCatalogObject {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        self.identity.key()
    }
    fn is_valid(&self) -> bool {
        MssqlCatalogObject::is_valid(self)
    }
}

impl CatalogRecipe for Objects {
    type Layout = ();
    type Row = MssqlCatalogObject;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::EVERY_TYPE);
    fn layouts(_: &CollectionBudget) -> Vec<()> {
        vec![()]
    }
    fn query(_: &(), window: CatalogWindow) -> String {
        objects(ObjectSelection::All(window))
    }
    fn decode(row: &NativeRow, _: &(), _: &GrammarProfile) -> Result<MssqlCatalogObject, RowError> {
        Ok(MssqlCatalogObject::decode(row)?)
    }
    fn is_whole(_: &MssqlCatalogObject) -> bool {
        true
    }
}
