//! A compact projection of separately timed catalog context. SQL bodies and original evidence tokens stay outside.
use culprit_model::disclosure::SqlDisclosure;
use culprit_portable_roster::{BuiltinPlanExt, PlanView};
use serde_json::{Value, json};

/// The admitted plan supplies the type schema. Only a current grant for this plan's owner can publish it.
pub fn type_schema(view: PlanView<'_>, disclosure: SqlDisclosure) -> Option<Value> {
    if !disclosure.for_owner(view.policy()).allows_original() {
        return None;
    }
    let words = culprit_core::analysis::plan_presentation::plan_view_resolved(view).ok()?.current_type_schema?;
    let schema = view.wire().mssql_facts()?.current_type_schema.as_deref()?;
    Some(json!(culprit_mssql_portable::plan::project_current_type_schema_json(schema, &words)))
}
