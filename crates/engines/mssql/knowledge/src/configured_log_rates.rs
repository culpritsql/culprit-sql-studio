//! Configured limits keep the scope each one is measured in and the integer the engine reported.

use crate::facts::{
    MssqlFact,
    scan::{self, OwnScan},
    snapshot::FactIn,
};
use crate::resources::{
    log_rates::{CONFIGURED_LOG_RATES_SOURCE, ConfiguredLogRateRead},
    pool::operational::lent_pool,
};
use culprit_check_kit::{
    own_reports::ReportContext,
    sections::{GenericDecl, SectionTitle, read_between},
};
use culprit_model::{
    Counter, Error, GenericSection, Result, SectionBody, SectionEntry, SectionValue, SourceOutcome, SourceState,
    UtcInstant, catalog_key,
    i18n::Message,
    locate_error, message, t,
    time::{Comparison, ComparisonReason},
};
use culprit_protocol::{own_rows::HostRow, saved_report::OwnRead};

pub const SECTION: GenericDecl = GenericDecl {
    id: "configured_log_rates",
    source: CONFIGURED_LOG_RATES_SOURCE,
    title: SectionTitle::new(catalog_key!("view.configured_log_rates.title")),
    invalid: catalog_key!("view.configured_log_rates.invalid"),
    fields: &["source_rows", "observed_at", "bytes_per_second"],
};

/// Configured limits say nothing about use, about what holds a commit back now or about a query.
pub(crate) fn explain_scanned<Scan: OwnScan>(
    context: &ReportContext<'_>,
    scan: &Scan,
) -> Result<Option<GenericSection>> {
    let Some(read) = scan::configured_log_rates(scan) else { return Ok(None) };
    let comparison = read.context.target.compare_with_scan(context.server, context.identity);
    let mut section = match comparison {
        Comparison::Compatible | Comparison::Incompatible(ComparisonReason::UnknownIdentity) => explain(read, true)?,
        Comparison::Incompatible(_) => return Err(locate_error!(invalid())),
    };
    if comparison != Comparison::Compatible {
        section.header.limitations.push(message!("view.observations.limit.namespace").into());
    }
    Ok(Some(section))
}

pub(crate) fn explain_saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<GenericSection> {
    lent_pool::<Row>(read)?;
    let point = match read.rows.as_slice() {
        [] => None,
        [row] => match row.own()? {
            MssqlFact::ConfiguredLogRateLimits(point) => Some((**point).clone()),
            _ => return Err(locate_error!(invalid())),
        },
        _ => return Err(locate_error!(invalid())),
    };
    let (coverage, complete) = (read.only_source()?.clone(), read.is_complete());
    let native = ConfiguredLogRateRead::from_original(read.context.clone(), coverage, point, complete)?;
    explain(&native, complete)
}

pub fn explain(read: &ConfiguredLogRateRead, read_complete: bool) -> Result<GenericSection> {
    if !read.is_valid_read(read_complete) {
        return Err(locate_error!(invalid()));
    }
    let point = read.observation.as_deref();
    let native_rows = read.source.records;
    let state = read.source.state;
    let identified =
        read.context.has_qualified_local_owner() && point.is_none_or(|point| point.workload_group_id.is_some());
    let partial = !read_complete || point.is_none() && native_rows != 0 || state == SourceState::Partial;
    let limitations = [
        Some(message!("view.configured_log_rates.limit.configuration")),
        Some(message!("view.configured_log_rates.limit.components")),
        Some(message!("view.configured_log_rates.limit.scopes")),
        Some(message!("view.configured_log_rates.limit.history")),
        (!identified).then(|| message!("view.configured_log_rates.limit.identity")),
        point
            .is_some_and(|point| point.observed_at.is_none())
            .then(|| message!("view.configured_log_rates.limit.clock")),
        partial.then(|| message!("view.configured_log_rates.limit.partial")),
    ];
    let outcome = SourceOutcome {
        source: SECTION.source_id(),
        state,
        reason: (state == SourceState::Unavailable).then(|| message!("view.configured_log_rates.unavailable").into()),
    };
    let mut values = vec![SectionValue::new(
        "source_rows",
        message!("ui.replication.native_rows"),
        Counter::new(native_rows.into()),
    )];
    let mut entries = Vec::new();
    if let Some(point) = point {
        let observed_at = point.observed_at.as_deref().map(UtcInstant::parse).transpose()?;
        values.push(SectionValue::new("observed_at", message!("view.storage.field.observed_at"), observed_at));
        entries = vec![
            entry(
                message!("view.configured_log_rates.scope.workload_group"),
                message!("view.configured_log_rates.meaning.workload_group"),
                point.workload_group_bytes_per_second,
            ),
            entry(
                message!("view.configured_log_rates.scope.resource_pool"),
                message!("view.configured_log_rates.meaning.resource_pool"),
                point.resource_pool_bytes_per_second,
            ),
            entry(
                message!("view.configured_log_rates.scope.instance"),
                message!("view.configured_log_rates.meaning.instance"),
                point.instance_bytes_per_second,
            ),
        ];
    }
    let summary = if point.is_some() {
        message!("view.configured_log_rates.summary.observed")
    } else {
        message!("view.configured_log_rates.summary.unavailable")
    };
    let mut section = SECTION.section(
        read.context.section_origin()?,
        &outcome,
        Some(point.is_some().into()),
        limitations.into_iter().flatten().map(Into::into).collect(),
        SectionBody { summary: Some(summary.into()), values, entries, ..Default::default() },
    );
    let (from, until) = read.context.read_times()?;
    read_between(&mut section, from, until);
    Ok(section)
}

fn entry(scope: Message, meaning: Message, limit: Option<Counter>) -> SectionEntry {
    SectionEntry {
        title: scope.into(),
        explanation: meaning.into(),
        values: vec![SectionValue::new("bytes_per_second", message!("view.configured_log_rates.metric.limit"), limit)],
        investigation: Vec::new(),
        verification: Vec::new(),
    }
}

fn invalid() -> Error {
    Error::invalid(t!("view.configured_log_rates.invalid"))
}

#[cfg(test)]
mod tests;
