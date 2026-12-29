//! The owner qualifies a selected table's original clock, scope and exact XTP gauges.
use super::{MSSQL_TABLE_MEMORY_SOURCE, MssqlTableMemory};
use crate::{
    catalog::reads::table_memory::TableMemory,
    reads::{Original, Scope},
};
use culprit_model::Counter;
use culprit_model::{
    Error, ErrorCode, LocalizedText, Metric, Result, SourceId, SourceOutcome, SourceState, catalog_key, format,
    i18n::{CatalogKey, Message},
    locate_error, message, t,
};

pub type TableMemoryReport =
    culprit_mssql_portable::reports::table_memory::TableMemoryReport<culprit_protocol::NativeReadContext>;

pub type TableMemoryOrigin =
    culprit_mssql_portable::reports::table_memory::TableMemoryOrigin<culprit_protocol::NativeReadContext>;

pub(super) fn explain(
    read: Original<'_, TableMemory>,
    point: Option<&MssqlTableMemory>,
    read_complete: bool,
) -> Result<TableMemoryReport> {
    let coverage = read.coverage;
    let (context, Scope { target, seen: metadata, .. }) = read.into_parts();
    let observed = u32::from(point.is_some());
    if observed > coverage.records || read_complete && observed != coverage.records {
        return Err(locate_error!(invalid()));
    }
    let missing = !read_complete || observed != coverage.records;
    let state = if missing {
        if observed == 0 { SourceState::Unavailable } else { SourceState::Partial }
    } else {
        coverage.state
    };
    let reason = if missing {
        Some(message!("view.table_memory.partial"))
    } else {
        coverage.failure_message(|code| match code {
            ErrorCode::PermissionDenied => message!("view.table_memory.permission"),
            ErrorCode::Unsupported => message!("view.table_memory.unsupported"),
            _ => message!("view.table_memory.unavailable"),
        })
    };
    let summary = if point.is_some() {
        t!("view.table_memory.recorded")
    } else if state == SourceState::NotApplicable {
        t!("view.table_memory.not_applicable")
    } else if state == SourceState::Empty {
        t!("view.table_memory.missing_row")
    } else {
        t!("view.table_memory.unavailable")
    };
    let metrics = point
        .map(|point| {
            vec![
                quantity(catalog_key!("view.table_memory.allocated_table"), point.allocated_table_kibibytes),
                quantity(catalog_key!("view.table_memory.used_table"), point.used_table_kibibytes),
                quantity(catalog_key!("view.table_memory.allocated_indexes"), point.allocated_indexes_kibibytes),
                quantity(catalog_key!("view.table_memory.used_indexes"), point.used_indexes_kibibytes),
            ]
        })
        .unwrap_or_default();
    let mut limitations = vec![
        t!("view.table_memory.limit.point"),
        t!("view.table_memory.limit.historical"),
        t!("view.table_memory.limit.versions"),
        t!("view.table_memory.limit.population"),
        t!("view.table_memory.limit.quantities"),
    ];
    if state == SourceState::Partial || missing {
        limitations.push(t!("view.table_memory.partial"));
    }
    Ok(TableMemoryReport {
        original: Some(TableMemoryOrigin { context, target: target.clone(), metadata: (**metadata).clone() }),
        source: SourceOutcome { source: coverage.source_id()?, state, reason: reason.map(LocalizedText::new) },
        read_complete,
        native_rows: Some(coverage.records),
        observed_rows: observed,
        title: super::REPORT_TITLE.display(),
        summary,
        metrics,
        limitations,
    })
}

pub fn unavailable(reason: &Message) -> TableMemoryReport {
    TableMemoryReport {
        original: None,
        source: SourceOutcome {
            source: SourceId::parse(MSSQL_TABLE_MEMORY_SOURCE).expect("a valid source identifier"),
            state: SourceState::Unavailable,
            reason: Some(LocalizedText::new(reason.clone())),
        },
        read_complete: false,
        native_rows: None,
        observed_rows: 0,
        title: super::REPORT_TITLE.display(),
        summary: reason.render(),
        metrics: Vec::new(),
        limitations: vec![
            t!("view.table_memory.limit.point"),
            t!("view.table_memory.limit.historical"),
            t!("view.table_memory.limit.quantities"),
        ],
    }
}
fn quantity(key: CatalogKey<'_>, value: Option<Counter>) -> Metric {
    Metric::said_text(
        key,
        value.map(|value| format::digits(value.into())).unwrap_or_else(|| t!("view.table_memory.unknown")),
    )
}
fn invalid() -> Error {
    culprit_protocol::CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests;
