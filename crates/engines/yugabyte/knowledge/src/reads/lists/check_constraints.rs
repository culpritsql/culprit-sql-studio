//! The check constraints, also those that nobody has validated.
use super::{DefinitionList, FOR_A_SCAN};
#[cfg(any(test, feature = "native-test-support"))]
use crate::family::{recorded, scripted::Answers};
use crate::{
    family::{
        catalog::{DefinitionKind, source_of},
        declared::Recipe,
        rights::OPEN,
    },
    own_scans::NodeAnalysis,
    reads::declaration::{DeclaredRecipe, PAGES},
};
use culprit_protocol::{
    RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
};

pub struct CheckConstraints;

impl DeclaredRecipe for CheckConstraints {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("yugabyte.check-constraints"),
        version: 2,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(FOR_A_SCAN),
        on_standby: OnStandby::Answers,
        sources: &[source_of(Self::KIND)],
        limit: PAGES,
        rights: OPEN,
    };
    const READ_BY: ScanUse<NodeAnalysis> = ScanUse::Shared;

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        vec![recorded::definitions(Self::KIND)]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({"properties": {"name": "orders_total_check", "validated": "false"}})
    }
}

impl DefinitionList for CheckConstraints {
    const KIND: DefinitionKind = DefinitionKind::Checks;
}
