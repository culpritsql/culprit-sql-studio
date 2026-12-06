//! The owner qualifies a selected table's original clock, scope and exact XTP gauges.
use super::{MSSQL_TABLE_MEMORY_SOURCE, MssqlTableMemory, MssqlTableMemoryMetadata};
use culprit_model::{
    Error, ErrorCode, LocalizedText, Metric, Result, SourceId, SourceOutcome, SourceState, StateSourceCoverage,
    catalog_key, format,
    i18n::{CatalogKey, Message},
    locate_error, t,
};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::NativeReadContext;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct TableMemoryReport {
    /// One indivisible original scope/target/clock; sharing withdraws it rather than manufacturing a masked owner.
    pub original: Option<TableMemoryOrigin>,
    pub source: SourceOutcome,
    pub read_complete: bool,
    pub native_rows: Option<u32>,
    pub observed_rows: u32,
    pub title: String,
    pub summary: String,
    pub metrics: Vec<Metric>,
    pub limitations: Vec<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct TableMemoryOrigin {
    pub context: NativeReadContext,
    pub target: MssqlObjectIdentity,
    pub metadata: MssqlTableMemoryMetadata,
}

/// A table-memory source with its requested table generation and qualified original coverage.
pub struct TableMemoryRead<'a> {
    context: NativeReadContext,
    target: &'a MssqlObjectIdentity,
    metadata: &'a MssqlTableMemoryMetadata,
    coverage: &'a StateSourceCoverage,
}

impl<'a> TableMemoryRead<'a> {
    pub fn from_original(
        context: NativeReadContext,
        target: &'a MssqlObjectIdentity,
        metadata: &'a MssqlTableMemoryMetadata,
        coverage: &'a StateSourceCoverage,
        records: u32,
    ) -> Result<Self> {
        if !coverage.is_valid() || !MssqlTableMemory::qualifies_capture(&context, target, metadata, coverage, records) {
            return Err(locate_error!(invalid()));
        }
        Ok(Self { context, target, metadata, coverage })
    }

    pub fn into_context(self) -> NativeReadContext {
        self.context
    }

    pub fn contains(&self, point: &MssqlTableMemory) -> bool {
        point.fits_original(&self.context, self.target, self.metadata)
    }

    pub fn explain(self, point: Option<&MssqlTableMemory>, read_complete: bool) -> Result<TableMemoryReport> {
        if point.is_some_and(|point| {
            !self.contains(point) || !matches!(self.coverage.state, SourceState::Collected | SourceState::Partial)
        }) {
            return Err(locate_error!(invalid()));
        }
        let Self { context, target, metadata, coverage } = self;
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
            Some(t!("view.table_memory.partial"))
        } else if let Some(stop) = coverage.stopped {
            Some(stop.error().message)
        } else {
            coverage.error_code.map(|code| match code {
                ErrorCode::PermissionDenied => t!("view.table_memory.permission"),
                ErrorCode::Unsupported => t!("view.table_memory.unsupported"),
                _ => t!("view.table_memory.unavailable"),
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
                    quantity(catalog_key!("view.table_memory.allocated_table"), &point.allocated_table_kibibytes),
                    quantity(catalog_key!("view.table_memory.used_table"), &point.used_table_kibibytes),
                    quantity(catalog_key!("view.table_memory.allocated_indexes"), &point.allocated_indexes_kibibytes),
                    quantity(catalog_key!("view.table_memory.used_indexes"), &point.used_indexes_kibibytes),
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
            original: Some(TableMemoryOrigin { context, target: target.clone(), metadata: metadata.clone() }),
            source: SourceOutcome { source: coverage.source_id()?, state, reason: reason.map(LocalizedText::raw) },
            read_complete,
            native_rows: Some(coverage.records),
            observed_rows: observed,
            title: t!("view.table_memory.title"),
            summary,
            metrics,
            limitations,
        })
    }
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
        title: t!("view.table_memory.title"),
        summary: reason.render(),
        metrics: Vec::new(),
        limitations: vec![
            t!("view.table_memory.limit.point"),
            t!("view.table_memory.limit.historical"),
            t!("view.table_memory.limit.quantities"),
        ],
    }
}
fn quantity(key: CatalogKey<'_>, value: &Option<String>) -> Metric {
    Metric::said_text(
        key,
        value.as_ref().map(|value| format::digits(value.clone())).unwrap_or_else(|| t!("view.table_memory.unknown")),
    )
}
fn invalid() -> Error {
    culprit_protocol::CollectionStop::InvalidPage.error()
}
