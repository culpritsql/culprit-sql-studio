//! Public observation fields from the authenticated native source.
use crate::telemetry::CollectionDescription;
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};
use serde_json::{Value, json};

pub fn describe_capture(source: &CollectionDescription, context: &mut Value) -> Result<()> {
    use crate::telemetry::SourceObservationEnvelope as Env;
    match source.observation.envelope() {
        Env::SampleHistory(header) => context["observed_at"] = json!(header.observed_at()),
        Env::EventHistory(history) => context["observed_at"] = json!(history.observed_at),
        Env::Activity(snapshot) => {
            context["observed_at"] = json!(snapshot.at);
            context["observed_from"] = json!(snapshot.observed_from);
            context["observed_until"] = json!(snapshot.observed_until);
        }
        Env::StateSnapshot(snapshot) => {
            context["dataset"] = Value::String(snapshot.dataset.qualified_name()?);
            context["observed_from"] = json!(snapshot.observed_from);
            context["observed_until"] = json!(snapshot.observed_until);
        }
        Env::CollectorConnection(description) => {
            let culprit_protocol::CollectionTarget::ConfiguredConnection(connection) = &source.target else {
                return Err(locate_error!(invalid(), "evidence.capture_context.configured_connection"));
            };
            context["configured_connection"] = json!(connection);
            context["collector_connection"] = json!(description);
        }
        Env::DerivedDiagnosis(description) => {
            context["derived"] = json!(description);
            context["observed_from"] = json!(description.observed_from);
            context["observed_until"] = json!(description.observed_until);
        }
        Env::Diagnostics(description) => {
            context["diagnostic"] = super::investigations::diagnostic_context(description)?
        }
        Env::QueryHistory(_) => (),
        Env::PagedSnapshot(_) => return Err(locate_error!(invalid(), "evidence.capture_context.paged_snapshot")),
    }
    Ok(())
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
