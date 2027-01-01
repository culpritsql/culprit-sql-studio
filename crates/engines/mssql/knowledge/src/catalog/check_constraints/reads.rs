use super::MssqlCheckConstraint;
use crate::capture_recipes::{CaptureLimit, limits};
use crate::catalog::EDITIONS;
use crate::catalog::reads::capture::{CatalogRecipe, ObjectsOf, expression_limit, statements};
use crate::catalog::sql::{CatalogWindow, check_constraints};
use crate::dataset::DatabaseAnalysis;
use crate::reads::{
    Cost, DatasetRead, DeclaredRecipe, MaskedText, OnStandby, Process, ReadId, ReadRow, Recipe, Repeats, Saved, Shared,
    Texts, WithoutRights,
};
use crate::row::{NativeRow, RowError};
use crate::safety::{Admission, DeclaredSql, Owner};
use crate::{read_sources, rights};
use culprit_model::{GrammarProfile, MeasurementScope, Result};
use culprit_protocol::{
    CollectionBudget, DefinitionContentKind, RecipePurpose, recipes::RecipeSubject, saved_scan::ScanUse,
};
#[cfg(any(test, feature = "native-test-support"))]
use {
    crate::catalog::reads::capture::fixture::{recording, with_text},
    crate::reads::{Answers, CUSTOMER_VALUE},
};

/// Every check constraint, and whether the server trusts it.
pub struct CheckConstraints;

impl DeclaredRecipe for CheckConstraints {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.check-constraints"),
        version: 5,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        editions: EDITIONS,
        rights: rights::STATE_AND_DEFINITION,
        without_rights: WithoutRights::ObjectsHidden,
        parts: &[],
        limit: CaptureLimit::List(limits::catalog_list),
        cost: Cost::ApprovedUnmeasured(
            "on an overloaded server with 2025 and 2,000 tables one statement took 557 ms before the check of the load ended the read, \
             and with 10,000 tables only 3 of 10 reads were whole",
        ),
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
        let definition = format!("([owner]<>N'{CUSTOMER_VALUE}')");
        vec![recording(with_text(super::fixture::row(), "definition_value", "definition_bytes", &definition))]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "name": "CK_child_amount", "parent_table": "Child", "identity": { "object_id": 102 } })
    }
}

impl DatasetRead for CheckConstraints {
    type Row = MssqlCheckConstraint;
    const SAVED: Saved = Saved {
        source: read_sources::catalog::CHECK_CONSTRAINTS.id,
        capture: "check-constraint-state",
        process: Process::IfKnown,
    };
    const READ_BY: ScanUse<DatabaseAnalysis> = ScanUse::Shared;
}

impl ReadRow for MssqlCheckConstraint {
    const TEXTS: Texts<Self> = Texts::Masked(&[MaskedText {
        kind: DefinitionContentKind::Expression,
        at: "definition/payload",
        text: |constraint| Some(&constraint.definition.payload),
        mask: |constraint, grammar| constraint.definition.redact(grammar),
    }]);
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        self.identity.key()
    }
    fn is_valid(&self) -> bool {
        MssqlCheckConstraint::is_valid(self)
    }
}

impl CatalogRecipe for CheckConstraints {
    type Layout = usize;
    type Row = MssqlCheckConstraint;
    const LIST: Option<ObjectsOf> = Some(ObjectsOf::PARENT_TABLES);
    fn layouts(budget: &CollectionBudget) -> Vec<usize> {
        vec![expression_limit(budget)]
    }
    fn query(limit: &usize, window: CatalogWindow) -> String {
        check_constraints(*limit, window)
    }
    fn decode(row: &NativeRow, limit: &usize, grammar: &GrammarProfile) -> Result<MssqlCheckConstraint, RowError> {
        Ok(MssqlCheckConstraint::decode(row, *limit, grammar)?)
    }
    fn is_whole(_: &MssqlCheckConstraint) -> bool {
        true
    }
}
