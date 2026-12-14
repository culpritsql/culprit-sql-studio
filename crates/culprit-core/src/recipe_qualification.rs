//! Concrete Core qualification specializations over the protocol's generic recipe qualification types.

pub type RecipeQualificationSummary = culprit_protocol::RecipeQualificationSummary<crate::telemetry::ReadWorkSummary>;
pub type RecipeQualificationAssessment =
    culprit_protocol::RecipeQualificationAssessment<crate::telemetry::RecipeCostReceipt>;
