//! The server's own performance counters, and beside them a saved read of the counters of one database: from a scan, from
//! one saved capture, and as text and JSON.
use super::{MssqlReport, counter_ratios};
use crate::{
    facts::{
        MssqlFact,
        scan::{self, OwnScan, SavedIn},
        snapshot::FactIn,
    },
    read_sources::resources::PERFORMANCE_COUNTERS,
    resources::performance::report::{
        PerformanceCounterReport, append_historical_limitation, explain, snapshot, unavailable,
    },
};
use culprit_check_kit::{
    own_reports::{Explained, Refused, ReportContext, only},
    presentation::{
        entries::ENTRY_LIMIT,
        statement::preview,
        text::BRIEF_FINDING_LIMIT,
        work_summary::{SourceQualification, Summary, append_remaining_limitations, render_summary},
    },
};
use culprit_model::{
    Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem, format, locate_error, message, plan::digest, t,
};
use culprit_mssql_portable::{
    capture::MssqlDataset,
    reports::performance::{MssqlResourceGovernorCounterKind, PerformanceCounterPopulation},
};
use culprit_protocol::{
    DatasetFields,
    capture_history::RecordedRead,
    captured_snapshot::CapturedSnapshotRead,
    own_rows::HostRow,
    own_scan::{RowOf, ScanFacts},
    saved_report::{LendsRead, OwnRead, SavedRows},
};
use serde_json::{Value, json};

pub(super) const OF_A_DATABASE: DatasetFields<MssqlDataset> =
    DatasetFields::Native(MssqlDataset::DatabasePerformanceCounters);

pub(super) fn scanned<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Explained<MssqlReport> {
    let invalid = || message!("view.performance_counters.invalid");
    let mut reports = Vec::new();
    match of_the_server(context, scan) {
        Ok(report) => reports.extend(report.map(Ok)),
        // The scan names the failure, and the section stays in its place and says it too.
        Err(_) => {
            reports.push(Err(Refused { source: PERFORMANCE_COUNTERS.id.to_owned(), reason: invalid() }));
            reports.push(Ok(unavailable(PerformanceCounterPopulation::SharedServer, &invalid())));
        }
    }
    if let Some(recorded) = scan::database_performance_counters(scan) {
        let report = of_one_database::<Scan>(recorded);
        reports.push(Ok(
            report.unwrap_or_else(|_| unavailable(PerformanceCounterPopulation::SelectedDatabase, &invalid()))
        ));
    }
    Explained::parts(reports, MssqlReport::PerformanceCounters)
}

/// The counters that the scan read itself.
pub(super) fn of_the_server(
    context: &ReportContext<'_>,
    scan: &impl OwnScan,
) -> Result<Option<PerformanceCounterReport>> {
    snapshot(scan.counters(), context.source(PERFORMANCE_COUNTERS.id))
}

/// Independent of the scan's own place, server and clocks.
fn of_one_database<Scan: OwnScan>(recorded: &SavedIn<Scan>) -> Result<PerformanceCounterReport> {
    match recorded {
        RecordedRead::Captured { read } => {
            let mut report = explain::<RowOf<Scan>>(&read.lend_read(OF_A_DATABASE)?)?;
            append_historical_limitation(&mut report.limitations);
            Ok(report)
        }
        RecordedRead::Unavailable { reason } => Ok(unavailable(PerformanceCounterPopulation::SelectedDatabase, reason)),
    }
}

/// A scan has one place for the counters of a database, beside its own and never among them.
pub(super) fn keep<Row, Scan>(scan: &mut Scan, read: Box<CapturedSnapshotRead<Row::Source, Row>>) -> Result<()>
where
    Row: HostRow,
    Scan: ScanFacts<FactIn<Row>>,
{
    let place = || culprit_protocol::scan_places!(@place MssqlFact DatabasePerformanceCounters);
    if scan.place(place())?.is_some() {
        return Err(DeliveryProblem::Conflict.error());
    }
    let recorded = RecordedRead::Captured { read };
    scan.fill(place(), Some(MssqlFact::DatabasePerformanceCounters(Box::new(recorded))))
}

pub(super) fn saved<Row: HostRow>(read: &OwnRead<'_, FactIn<Row>>) -> Result<MssqlReport> {
    Ok(MssqlReport::PerformanceCounters(vec![explain(read)?]))
}

pub(super) fn text(report: &PerformanceCounterReport) -> String {
    let mut text = render_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() },
            limitations: &report.limitations,
        },
        |_| {},
    );
    if report.population == PerformanceCounterPopulation::SelectedDatabase {
        text.push('\n');
        let scope = match (&report.database, &report.native_database_id) {
            (Some(database), Some(id)) => {
                t!("view.performance_counters.database", database = preview(database), id = id)
            }
            _ => t!("view.performance_counters.selected_scope"),
        };
        text.push_str(&scope);
    }
    if report.population == PerformanceCounterPopulation::SharedPool {
        text.push('\n');
        text.push_str(&t!("view.performance_counters.pool_scope"));
    }
    text.push('\n');
    text.push_str(&t!(
        "view.performance_counters.counts",
        native_sets = known(report.native_observations),
        sets = format::digits(report.observed_observations.to_string()),
        native = known(report.native_counter_rows),
        observed = format::digits(report.observed_counter_rows.to_string()),
        presented = format::digits(report.presented_counter_rows.to_string())
    ));
    text.push('\n');
    text.push_str(&t!(
        "view.performance_counters.cli.printed",
        printed = format::digits(report.entries.len().min(BRIEF_FINDING_LIMIT).to_string())
    ));
    if let Some(context) = &report.context {
        let (from, until) = context.bounds();
        text.push('\n');
        text.push_str(&t!("view.wait_counters.bounds", from = from, until = until));
    }
    for entry in report.entries.iter().take(BRIEF_FINDING_LIMIT) {
        text.push_str("\n\n");
        text.push_str(&entry.family_label);
        text.push('\n');
        text.push_str(&entry.explanation);
        text.push('\n');
        text.push_str(&t!(
            "view.counter_ratios.cli.metric",
            label = &entry.metric.label,
            value = entry.metric.text.as_deref().unwrap_or_default()
        ));
        text.push('\n');
        text.push_str(&t!(
            "view.performance_counters.cli.native",
            object = preview(&entry.native_object),
            name = preview(&entry.native_name),
            instance =
                entry.native_instance.as_deref().map(preview).unwrap_or_else(|| t!("view.counter_ratios.uninstanced")),
            native_type = entry.native_type.clone().unwrap_or_else(|| t!("view.performance_counters.unknown")),
            raw = &entry.raw_value,
            at = entry.observed_at.clone().unwrap_or_else(|| t!("view.performance_counters.unknown"))
        ));
        if let Some(resource) = &entry.resource_governor {
            let mut fields =
                vec![(t!("view.performance_counters.native.governor_pool_id"), resource.native_pool_id.as_deref())];
            if resource.kind == MssqlResourceGovernorCounterKind::WorkloadGroup {
                fields.insert(
                    0,
                    (t!("view.performance_counters.native.governor_group_id"), resource.native_group_id.as_deref()),
                );
            }
            for (label, value) in fields {
                text.push('\n');
                text.push_str(&t!(
                    "view.counter_ratios.cli.metric",
                    label = label,
                    value = value
                        .map(|value| format::digits(value.into()))
                        .unwrap_or_else(|| t!("view.performance_counters.unknown"))
                ));
            }
            text.push('\n');
            text.push_str(&t!(
                "view.counter_ratios.cli.metric",
                label = t!("view.performance_counters.native.governor_statistics_started"),
                value = resource
                    .statistics_started_without_offset
                    .clone()
                    .unwrap_or_else(|| t!("view.performance_counters.unknown"))
            ));
        }
    }
    if !report.missing_fields.is_empty() {
        text.push('\n');
        text.push_str(&t!(
            "view.performance_counters.missing",
            count = format::digits(report.missing_fields.len().to_string())
        ));
    }
    if let Some(ratios) = &report.ratios {
        text.push_str("\n\n");
        text.push_str(&counter_ratios::text(ratios));
    }
    append_remaining_limitations(&mut text, &report.limitations);
    text
}
fn known(count: Option<u32>) -> String {
    count.map(|value| format::digits(value.to_string())).unwrap_or_else(|| t!("view.performance_counters.unknown"))
}

pub(super) fn shown(report: &PerformanceCounterReport, _: SqlDisclosure) -> Value {
    value(report)
}

pub(super) fn local<Row: HostRow>(
    report: &MssqlReport,
    _: &dyn SavedRows<FactIn<Row>>,
    _: Option<SqlDisclosure>,
) -> Result<Value> {
    let MssqlReport::PerformanceCounters(reports) = report else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    Ok(value(only(reports)?))
}

/// Compact informational values do not disclose private native labels or make per-database pressure claims.
fn value(counters: &PerformanceCounterReport) -> Value {
    json!({
        "population":counters.population,
        "title":counters.title,"summary":counters.summary,"source_state":counters.source_state,
        "native_database_id":counters.native_database_id,"database":counters.database,
        "read_bounds":counters.context.as_ref().map(|context| {
            let (from, until) = context.bounds();
            json!({"observed_from":from,"observed_until":until})
        }),
        "read_complete":counters.read_complete,"native_observations":counters.native_observations,"observed_observations":counters.observed_observations,
        "native_counter_rows":counters.native_counter_rows,"observed_counter_rows":counters.observed_counter_rows,
        "presented_counter_rows":counters.presented_counter_rows,"returned_counter_rows":counters.entries.len().min(ENTRY_LIMIT),"omitted_counter_rows":counters.entries.len().saturating_sub(ENTRY_LIMIT),"entries_limited":counters.entries_limited || counters.entries.len()>ENTRY_LIMIT,
        "ratios":counters.ratios.as_deref().map(counter_ratios::value),
        "missing_fields":counters.missing_fields,
        "entries":counters.entries.iter().take(ENTRY_LIMIT).map(|entry|json!({
            "reference":digest(format!("{}:{}",entry.observation_key,entry.counter_key).as_bytes()),
            "field":entry.field,"family":entry.family,"scope":entry.scope,"availability":entry.availability,
            "resource_governor":entry.resource_governor,
            "observed_at":entry.observed_at,"nature":entry.nature,"unit":entry.unit,"reset":entry.reset,
            "metric":entry.metric,"explanation":entry.explanation,
        })).collect::<Vec<_>>(),"limitations":counters.limitations,
    })
}

#[cfg(test)]
mod tests;
