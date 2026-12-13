//! One observed resource-name/time request reads warehouse originals without constructing a source provider.
use crate::{
    bounded_output,
    output::{Format, Out},
};
use clap::Args;
use culprit_model::{error::Result, error_detail::DeliveryProblem, t};
use culprit_read::cancellation::CollectionCancellation;
use culprit_workspace::evidence::EvidenceConfig;
use culprit_workspace::evidence::IncidentRequest;
use culprit_workspace::presentation::native;
use std::{io::Write, path::PathBuf};

#[derive(Args)]
pub(crate) struct IncidentArgs {
    #[arg(value_name = "RESOURCE", help=culprit_model::t!("incident.cli.resource_name"))]
    pub(crate) resource: String,
    #[arg(long, value_name="RFC3339", help=culprit_model::t!("incident.cli.around"))]
    pub(crate) around: String,
    #[arg(long, value_name="FILE", help=culprit_model::t!("evidence.cli.config"))]
    pub(crate) config: PathBuf,
    #[arg(long, default_value_t=bounded_output::DEFAULT_JSON_BYTES, help=culprit_model::t!("evidence.cli.max_output_bytes"))]
    pub(crate) max_output_bytes: usize,
}
pub(crate) async fn run(args: IncidentArgs, out: &Out, roster: std::sync::Arc<culprit_model::Roster>) -> Result<u8> {
    if !matches!(out.format(), Format::Json | Format::Text) {
        return Err(culprit_model::error::Error::invalid(t!("evidence.cli.format")));
    }
    bounded_output::validate_json_limit(args.max_output_bytes)?;
    // Only independently named warehouse/recovery profiles are resolved. No provider/factory/source login exists.
    let service =
        culprit_workspace::evidence::builtin_runtime(roster).evidence(&EvidenceConfig::from_file(&args.config)?)?;
    let cancellation = CollectionCancellation::default();
    let result = crate::collection_shutdown::run(
        &cancellation,
        service.incident_named(&args.resource, &args.around, IncidentRequest::default_budget(), &cancellation),
    )
    .await?;
    let bytes = if out.format() == Format::Json {
        bounded_output::json(&result, args.max_output_bytes)?
    } else {
        let text = native::incidents(&result);
        if text.len() > args.max_output_bytes {
            return Err(DeliveryProblem::Capacity.error());
        }
        text.into_bytes()
    };
    std::io::stdout()
        .lock()
        .write_all(&bytes)
        .map_err(|_| culprit_model::error::Error::internal(t!("cli.output_failed")))?;
    Ok(if result.discovery_complete { 0 } else { 2 })
}
#[cfg(test)]
pub(crate) mod tests;
