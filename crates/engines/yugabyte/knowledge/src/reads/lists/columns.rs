//! The columns of the tables. A default has only its digest.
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

pub struct Columns;

impl DeclaredRecipe for Columns {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("yugabyte.columns"),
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
        serde_json::json!({"properties": {"column_name": "note", "data_type": "text", "ordinal": "1"}})
    }
}

impl DefinitionList for Columns {
    const KIND: DefinitionKind = DefinitionKind::Columns;
}
