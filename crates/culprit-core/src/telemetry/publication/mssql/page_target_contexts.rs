//! Warehouse references disclose no native member names. Only the authenticated manifest can restore them;
//! reference digests bind content and relationships, not independently measured native authority.

use culprit_mssql::request_work::page_waits::PageScopeAdmission;

use culprit_mssql::request_work::page_waits::PageTargetScope;

use crate::telemetry::*;
use culprit_model::Result;
use culprit_model::locate_error;
use culprit_model::{error_detail::DeliveryProblem, time::ObservationBounds};
use culprit_protocol::{CollectionTarget, NativeReadContext};
use serde_json::{Value, json};

#[doc(hidden)]
pub fn project(context: &NativeReadContext) -> Result<Value> {
    if !(PageTargetScope::SharedResource { context: Box::new(context.clone()) }).is_valid() {
        return Err(locate_error!(invalid(), "evidence.page_target_projection.scope"));
    }
    let mut value = serde_json::to_value(context)
        .map_err(|_| locate_error!(invalid(), "evidence.page_target_projection.context_serialize"))?;
    value["target"] = json!({"key":context.target.telemetry_id().map_err(|_|locate_error!(invalid(), "evidence.page_target_projection.target_key"))?});
    value["partition"] = culprit_mssql::publication_references::partition_reference(&context.partition)?;
    Ok(value)
}

pub fn restore(details: &mut Value, source: &CollectionDescription) -> Result<()> {
    source.restore_page_target_reference(details)
}

impl CollectionDescription {
    pub(in crate::telemetry::publication) fn restore_page_target_reference(&self, details: &mut Value) -> Result<()> {
        let Some(scope) = details.pointer_mut("/target/scope") else { return Ok(()) };
        match scope.get("kind").and_then(Value::as_str) {
            Some("request-database") => return Ok(()),
            Some("shared-resource") => {}
            _ => return Err(locate_error!(invalid())),
        }
        let projected = scope.get_mut("context").ok_or_else(|| locate_error!(invalid()))?;
        if projected.get("target")
            != Some(&json!({"key":self.target.telemetry_id().map_err(|_|locate_error!(invalid()))?}))
            || projected.get("partition")
                != Some(&culprit_mssql::publication_references::partition_reference(&self.partition)?)
            || !self.is_partition_qualified()
            || !self.partition_is_consistent()
            || !matches!(self.target, CollectionTarget::Shared(_))
        {
            return Err(locate_error!(invalid()));
        }
        let mut native = projected.clone();
        native["target"] = serde_json::to_value(&self.target).map_err(|_| locate_error!(invalid()))?;
        native["partition"] = serde_json::to_value(&self.partition).map_err(|_| locate_error!(invalid()))?;
        let context: NativeReadContext = serde_json::from_value(native).map_err(|_| locate_error!(invalid()))?;
        let Some(snapshot) = self.observation.snapshot() else { return Err(locate_error!(invalid())) };
        let Some(bounds) = ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until) else {
            return Err(locate_error!(invalid()));
        };
        if !(PageTargetScope::SharedResource { context: Box::new(context.clone()) }).is_valid()
            || !bounds.contains(&context.observed_from)
            || !bounds.contains(&context.observed_until)
            || project(&context)? != *projected
        {
            return Err(locate_error!(invalid()));
        }
        *projected = serde_json::to_value(context).map_err(|_| locate_error!(invalid()))?;
        Ok(())
    }
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
