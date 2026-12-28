//! A compact projection of separately timed catalog context. SQL bodies and original evidence tokens stay outside.
use culprit_model::disclosure::SqlDisclosure;
use culprit_portable_roster::PlanView;
use serde_json::Value;

/// The admitted plan supplies the type schema. Only a current grant for this plan's owner can publish it.
pub fn type_schema(view: PlanView<'_>, disclosure: SqlDisclosure) -> Option<Value> {
    culprit_core::analysis::plan_presentation::type_schema_json(view, disclosure)
}
