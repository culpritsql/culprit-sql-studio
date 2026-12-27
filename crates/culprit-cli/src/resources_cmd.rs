//! Source-free archive discovery is dispatched before opening any workspace or source provider.
use crate::{
    arguments::parse_cursor,
    bounded_output,
    output::{Format, Out},
};
use clap::Args;
use culprit_core::PublishedResources;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_model::{error::Result, error_detail::DeliveryProblem, format, t};
use culprit_protocol::{
    PublishedResourceCoverage, PublishedResourceCursor, PublishedResourceGap, PublishedResourceRequest,
    PublishedResourceTime, PublishedResourceWindow,
};
use culprit_workspace::evidence::EvidenceConfig;
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;

#[derive(Args)]
pub(crate) struct ResourcesArgs {
    #[arg(long,value_name="FILE",help=culprit_model::t!("evidence.cli.config"))]
    config: PathBuf,
    #[arg(long,value_name="UTC",help=culprit_model::t!("resources.cli.as_of"))]
    as_of: Option<String>,
    #[arg(long,value_name="UTC",requires="until",help=culprit_model::t!("resources.cli.from"))]
    from: Option<String>,
    #[arg(long,value_name="UTC",requires="from",help=culprit_model::t!("resources.cli.until"))]
    until: Option<String>,
    #[arg(long,default_value_t=culprit_protocol::MAX_PUBLISHED_RESOURCE_PAGE_ROWS,value_parser=clap::value_parser!(u32).range(1..=i64::from(culprit_protocol::MAX_PUBLISHED_RESOURCE_PAGE_ROWS)),help=culprit_model::t!("resources.cli.page_rows"))]
    page_rows: u32,
    #[arg(long,value_name="JSON",requires="as_of",value_parser=parse_cursor,help=culprit_model::t!("resources.cli.cursor"))]
    cursor: Option<PublishedResourceCursor>,
    #[arg(long,default_value_t=bounded_output::DEFAULT_JSON_BYTES,help=culprit_model::t!("evidence.cli.max_output_bytes"))]
    max_output_bytes: usize,
}
impl ResourcesArgs {
    fn request(&self) -> Result<PublishedResourceRequest> {
        let window = match (&self.from, &self.until) {
            (Some(from), Some(until)) => Some(PublishedResourceWindow { from: from.clone(), until: until.clone() }),
            (None, None) => None,
            _ => return Err(DeliveryProblem::InvalidContract.error()),
        };
        let request = PublishedResourceRequest {
            as_of: self.as_of.clone().unwrap_or_else(|| PublishedResourceRequest::default().as_of),
            window,
            after: self.cursor.clone(),
            page_rows: self.page_rows,
        };
        request.validate()?;
        Ok(request)
    }
}
pub(crate) async fn run(args: ResourcesArgs, out: &Out, roster: std::sync::Arc<culprit_model::Roster>) -> Result<u8> {
    if !matches!(out.format(), Format::Text | Format::Json) {
        return Err(culprit_model::error::Error::invalid(t!("evidence.cli.format")));
    }
    bounded_output::validate_json_limit(args.max_output_bytes)?;
    let request = args.request()?;
    let service = culprit_workspace::evidence::builtin_runtime(roster.clone())
        .evidence(&EvidenceConfig::from_file(&args.config)?)?;
    let cancellation = CancellationToken::new();
    let report = crate::collection_shutdown::run(
        &cancellation,
        service.resources(&request, EvidenceReadBudget::default(), &cancellation),
    )
    .await?;
    let owners = admit_resources(&report, &roster)?;
    let bytes = if out.format() == Format::Json {
        bounded_output::json(&report, args.max_output_bytes)?
    } else {
        let text = human(&report, &owners);
        if text.len() > args.max_output_bytes {
            return Err(DeliveryProblem::Capacity.error());
        }
        text.into_bytes()
    };
    out.bytes(&bytes)?;
    Ok(if report.discovery_complete { 0 } else { 2 })
}
fn admit_resources(report: &PublishedResources, roster: &culprit_model::Roster) -> Result<Vec<culprit_model::Engine>> {
    report.resources.iter().map(|resource| roster.require(&resource.engine)).collect()
}

fn human(report: &PublishedResources, owners: &[culprit_model::Engine]) -> String {
    let mut lines = vec![
        t!("resources.cli.scope", as_of = preview(&report.as_of)),
        t!(
            "resources.cli.summary",
            n = report.resources.len() as f64,
            count = format::count(report.resources.len() as f64)
        ),
    ];
    for (resource, owner) in report.resources.iter().zip(owners) {
        lines.push(t!(
            "resources.cli.entry",
            database = preview(&resource.database_name),
            engine = owner.label(),
            source = preview(&resource.source_name),
            from = preview(&resource.collected_from),
            until = preview(&resource.collected_until)
        ));
        match &resource.coverage {
            PublishedResourceCoverage::Snapshot { sources } if sources.iter().any(|source| !source.complete_scope) => {
                lines.push(t!("resources.cli.native_partial"))
            }
            PublishedResourceCoverage::Activity { coverage } if !coverage.complete_scope => {
                lines.push(t!("resources.cli.native_partial"))
            }
            PublishedResourceCoverage::Unknown => lines.push(t!("resources.cli.native_unknown")),
            _ => {}
        }
        if matches!(resource.native_time, PublishedResourceTime::Unknown) {
            lines.push(t!("resources.cli.clock_unknown"));
        }
    }
    if report.next.is_some() {
        lines.push(t!("resources.cli.more"));
    }
    let mut is_unavailable = false;
    for gap in &report.gaps {
        match gap {
            PublishedResourceGap::MoreCandidates => {}
            PublishedResourceGap::DamagedRows { damaged } => lines.push(damaged.explanation()),
            _ => is_unavailable = true,
        }
    }
    if is_unavailable {
        lines.push(t!("resources.cli.unavailable"));
    }
    lines.join("\n") + "\n"
}
fn preview(value: &str) -> String {
    format::escaped_preview(value, 256).text
}
#[cfg(test)]
mod tests;
