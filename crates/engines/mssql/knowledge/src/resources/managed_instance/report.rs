//! Interpretation of one validated native history; current observer and custody details stay private.
use super::{MssqlManagedInstanceResourceLayout, MssqlManagedInstanceResourceSample, ResourceIntervals};
use crate::catalog::MssqlCatalogAvailability;
use culprit_model::{ErrorCode, SourceState, format, i18n::Message, message, t};

pub use culprit_mssql_portable::reports::managed_instance::{
    ManagedInstanceResourceField, ManagedInstanceResourceInterval, ManagedInstanceResourceReport,
};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.mi_resources.title"));

impl ResourceIntervals<'_> {
    pub fn explain(self) -> ManagedInstanceResourceReport {
        let Self { history, observations, read_complete } = self;
        let mut report = unavailable(&culprit_model::message!("view.mi_resources.unavailable"));
        report.source_state =
            if !read_complete && matches!(history.coverage.state, SourceState::Collected | SourceState::Partial) {
                SourceState::Partial
            } else {
                history.coverage.state
            };
        report.native_source = Some(history.coverage.clone());
        report.read_complete = read_complete;
        report.from = Some(history.from.clone());
        report.until = Some(history.until.clone());
        report.observed_at = Some(history.observed_at.clone());
        report.native_rows = matches!(history.coverage.state, SourceState::Collected | SourceState::Partial)
            .then_some(history.native_rows);
        report.recorded_rows = Some(history.coverage.records);
        report.observed_rows = observations.len() as u32;
        report.layout = Some(history.layout.clone());
        if !observations.is_empty() {
            report.summary = t!(
                "view.mi_resources.summary",
                n = report.observed_rows,
                count = format::digits(report.observed_rows.to_string())
            );
        }
        if !read_complete {
            report.limitations.push(t!("view.mi_resources.limit.body"));
        }
        if !history.coverage.complete_scope {
            report.limitations.push(t!("view.mi_resources.limit.partial"));
        }
        if let Some(code) = history.coverage.error_code {
            report.limitations.push(match code {
                ErrorCode::PermissionDenied => t!("view.mi_resources.limit.permission"),
                ErrorCode::Unsupported => t!("view.mi_resources.limit.unsupported"),
                _ => t!("view.mi_resources.limit.failed"),
            });
        }
        if let Some(stop) = history.coverage.stopped {
            report.limitations.push(stop.error().message);
        }
        for row in observations {
            report.intervals.push(interval(row, &history.layout));
        }
        report
    }
}

pub fn unavailable(reason: &Message) -> ManagedInstanceResourceReport {
    ManagedInstanceResourceReport {
        title: REPORT_TITLE.display(),
        summary: reason.render(),
        source_state: SourceState::Unavailable,
        native_source: None,
        read_complete: false,
        from: None,
        until: None,
        observed_at: None,
        native_rows: None,
        recorded_rows: None,
        observed_rows: 0,
        layout: None,
        intervals: vec![],
        limitations: vec![
            t!("view.mi_resources.limit.scope"),
            t!("view.mi_resources.limit.publication"),
            t!("view.mi_resources.limit.meaning"),
            t!("view.mi_resources.limit.clock"),
        ],
        investigation: t!("view.mi_resources.investigate"),
        verify: t!("view.mi_resources.verify"),
    }
}

fn interval(
    row: &MssqlManagedInstanceResourceSample,
    layout: &MssqlManagedInstanceResourceLayout,
) -> ManagedInstanceResourceInterval {
    let fields = vec![
        field(
            "avg_cpu_percent",
            t!("view.mi_resources.field.cpu"),
            layout.cpu,
            &row.avg_cpu_percent,
            DisplayKind::Number,
        ),
        field(
            "virtual_core_count",
            t!("view.mi_resources.field.cores"),
            layout.virtual_core_count,
            &row.virtual_core_count,
            DisplayKind::Number,
        ),
        field(
            "reserved_storage_mb",
            t!("view.mi_resources.field.reserved"),
            layout.reserved_storage_mb,
            &row.reserved_storage_mb,
            DisplayKind::Number,
        ),
        field(
            "storage_space_used_mb",
            t!("view.mi_resources.field.used"),
            layout.storage_space_used_mb,
            &row.storage_space_used_mb,
            DisplayKind::Number,
        ),
        field(
            "io_request",
            t!("view.mi_resources.field.requests"),
            layout.io_request,
            &row.io_request,
            DisplayKind::Number,
        ),
        field(
            "io_bytes_read",
            t!("view.mi_resources.field.read"),
            layout.io_bytes_read,
            &row.io_bytes_read,
            DisplayKind::Number,
        ),
        field(
            "io_bytes_written",
            t!("view.mi_resources.field.written"),
            layout.io_bytes_written,
            &row.io_bytes_written,
            DisplayKind::Number,
        ),
        field(
            "resource_type",
            t!("view.mi_resources.field.resource_type"),
            layout.resource_type,
            &row.resource_type,
            DisplayKind::Text,
        ),
        field(
            "resource_name",
            t!("view.mi_resources.field.resource_name"),
            layout.resource_name,
            &row.resource_name,
            DisplayKind::Text,
        ),
        field("sku", t!("view.mi_resources.field.tier"), layout.sku, &row.sku, DisplayKind::Text),
        field(
            "hardware_generation",
            t!("view.mi_resources.field.hardware"),
            layout.hardware_generation,
            &row.hardware_generation,
            DisplayKind::Text,
        ),
    ];
    ManagedInstanceResourceInterval { started_at: row.started_at.clone(), ended_at: row.ended_at.clone(), fields }
}
#[derive(Clone, Copy)]
enum DisplayKind {
    Number,
    Text,
}
fn field(
    key: &str,
    label: String,
    availability: MssqlCatalogAvailability,
    native: &Option<String>,
    kind: DisplayKind,
) -> ManagedInstanceResourceField {
    ManagedInstanceResourceField {
        key: key.into(),
        label,
        availability,
        native_value: native.clone(),
        missing_reason: native.is_none().then(|| {
            match availability {
                MssqlCatalogAvailability::Available => message!("ui.memory_failures.not_reported"),
                MssqlCatalogAvailability::Unsupported => message!("view.mi_resources.field_unsupported"),
                MssqlCatalogAvailability::PermissionDenied => message!("view.mi_resources.field_permission"),
                MssqlCatalogAvailability::Unknown => message!("view.mi_resources.field_unknown"),
            }
            .into()
        }),
        value: native.as_ref().map(|value| {
            if matches!(kind, DisplayKind::Number) { format::digits(value.clone()) } else { value.clone() }
        }),
    }
}
