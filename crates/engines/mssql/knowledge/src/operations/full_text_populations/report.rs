//! Interpret the exact original native populations. A qualified row describes one capture, not continuous progress.
use super::{
    MAX_FULL_TEXT_POPULATIONS, MSSQL_FULL_TEXT_POPULATIONS_SOURCE, MssqlFullTextPopulation,
    MssqlFullTextPopulationMetadata, MssqlFullTextPopulationTarget, invalid,
};
use culprit_model::{
    ErrorCode, LocalizedText, Metric, Result, SourceId, SourceOutcome, SourceState, StateSourceCoverage, catalog_key,
    format,
    i18n::{CatalogKey, Message},
    locate_error, t,
};
use culprit_protocol::NativeReadContext;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct FullTextPopulationEntry {
    pub observation_key: String,
    pub position: u32,
    pub observed_at: String,
    pub status: Option<i32>,
    pub summary: String,
    pub metrics: Vec<Metric>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct FullTextPopulationOrigin {
    pub metadata: MssqlFullTextPopulationMetadata,
    pub context: NativeReadContext,
    pub target: MssqlFullTextPopulationTarget,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct FullTextPopulationReport {
    pub original: Option<FullTextPopulationOrigin>,
    pub source: SourceOutcome,
    pub read_complete: bool,
    pub native_rows: Option<u32>,
    pub observed_rows: u32,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub investigation: String,
    pub verify: String,
    pub entries: Vec<FullTextPopulationEntry>,
}

/// The original selected index and bounded population roster, qualified by its native owner.
pub struct FullTextPopulationRead<'a> {
    context: NativeReadContext,
    target: &'a MssqlFullTextPopulationTarget,
    metadata: &'a MssqlFullTextPopulationMetadata,
    coverage: &'a StateSourceCoverage,
}

impl<'a> FullTextPopulationRead<'a> {
    pub fn from_original(
        context: NativeReadContext,
        target: &'a MssqlFullTextPopulationTarget,
        metadata: &'a MssqlFullTextPopulationMetadata,
        coverage: &'a StateSourceCoverage,
    ) -> Result<Self> {
        if !coverage.is_valid()
            || coverage.source != MSSQL_FULL_TEXT_POPULATIONS_SOURCE
            || coverage.records > MAX_FULL_TEXT_POPULATIONS
            || !MssqlFullTextPopulation::qualifies_capture(&context, target, metadata)
        {
            return Err(locate_error!(invalid()));
        }
        Ok(Self { context, target, metadata, coverage })
    }

    pub fn into_context(self) -> NativeReadContext {
        self.context
    }

    pub fn contains(&self, point: &MssqlFullTextPopulation) -> bool {
        point.fits_original(&self.context, self.target, self.metadata)
    }

    pub fn explain(
        self,
        mut points: Vec<(&str, &MssqlFullTextPopulation)>,
        read_complete: bool,
    ) -> Result<FullTextPopulationReport> {
        let count = points.len();
        if count > self.coverage.records as usize || read_complete && count != self.coverage.records as usize {
            return Err(locate_error!(invalid()));
        }
        let mut positions = BTreeSet::new();
        for (key, point) in &points {
            if !self.contains(point)
                || point.key()? != *key
                || !positions.insert(point.position)
                || !matches!(self.coverage.state, SourceState::Collected | SourceState::Partial)
            {
                return Err(locate_error!(invalid()));
            }
        }
        let Self { context, target, metadata, coverage } = self;
        let missing = !read_complete || points.len() != coverage.records as usize;
        let state = if missing {
            if points.is_empty() { SourceState::Unavailable } else { SourceState::Partial }
        } else {
            coverage.state
        };
        let reason = if missing {
            Some(t!("view.full_text_populations.partial"))
        } else if let Some(stop) = coverage.stopped {
            Some(stop.error().message)
        } else {
            coverage.error_code.map(|code| {
                t!(
                    "view.full_text_populations.unavailable_reason",
                    reason = match code {
                        ErrorCode::PermissionDenied => "permission",
                        ErrorCode::Unsupported => "unsupported",
                        _ => "read",
                    }
                )
            })
        };
        let mut limitations = vec![
            t!("view.full_text_populations.limit.point"),
            t!("view.full_text_populations.limit.identity"),
            t!("view.full_text_populations.limit.time"),
        ];
        if matches!(state, SourceState::Partial | SourceState::Unavailable) {
            limitations.push(t!("view.full_text_populations.partial"));
        }
        points.sort_by_key(|(_, point)| point.position);
        let entries = points
            .iter()
            .map(|(row, point)| FullTextPopulationEntry {
                observation_key: (*row).to_owned(),
                position: point.position,
                observed_at: point.observed_at.clone(),
                status: point.status,
                summary: t!(
                    "view.full_text_populations.status",
                    state = match point.status {
                        Some(3) => "starting",
                        Some(5) => "processing",
                        Some(7) => "stopped",
                        Some(11) => "aborted",
                        Some(12) => "semantic",
                        _ => "unknown",
                    }
                ),
                metrics: vec![
                    native_pair(
                        catalog_key!("view.full_text_populations.status_code"),
                        point.status,
                        &point.status_description,
                    ),
                    native_pair(
                        catalog_key!("view.full_text_populations.population_type"),
                        point.population_type,
                        &point.population_type_description,
                    ),
                    native_pair(
                        catalog_key!("view.full_text_populations.completion_type"),
                        point.completion_type,
                        &point.completion_type_description,
                    ),
                    native_pair(
                        catalog_key!("view.full_text_populations.queued_type"),
                        point.queued_population_type,
                        &point.queued_population_type_description,
                    ),
                    quantity(catalog_key!("view.full_text_populations.ranges"), point.range_count),
                    quantity(catalog_key!("view.full_text_populations.completed_ranges"), point.completed_range_count),
                    quantity(
                        catalog_key!("view.full_text_populations.outstanding_batches"),
                        point.outstanding_batch_count,
                    ),
                    Metric::said_text(
                        catalog_key!("view.full_text_populations.started_local"),
                        point
                            .started_without_offset
                            .clone()
                            .unwrap_or_else(|| t!("view.full_text_populations.unknown")),
                    ),
                    Metric::said_text(
                        catalog_key!("view.full_text_populations.clustered_scan"),
                        t!(
                            "view.full_text_populations.boolean",
                            state = match point.clustered_index_scan {
                                Some(true) => "yes",
                                Some(false) => "no",
                                None => "unknown",
                            }
                        ),
                    ),
                ],
            })
            .collect();
        Ok(FullTextPopulationReport {
            original: Some(FullTextPopulationOrigin { metadata: metadata.clone(), context, target: target.clone() }),
            source: SourceOutcome { source: coverage.source_id()?, state, reason: reason.map(LocalizedText::raw) },
            read_complete,
            native_rows: Some(coverage.records),
            observed_rows: points.len() as u32,
            title: t!("view.full_text_populations.title"),
            summary: if state == SourceState::Partial {
                t!("view.full_text_populations.partial_summary", count = format::digits(points.len().to_string()))
            } else if !matches!(state, SourceState::Collected | SourceState::Empty) {
                t!("view.full_text_populations.unavailable")
            } else if points.is_empty() {
                t!("view.full_text_populations.empty")
            } else {
                t!("view.full_text_populations.summary", count = format::digits(points.len().to_string()))
            },
            limitations,
            investigation: t!("view.full_text_populations.investigate"),
            verify: t!("view.full_text_populations.verify"),
            entries,
        })
    }
}

pub fn unavailable(reason: &Message) -> FullTextPopulationReport {
    FullTextPopulationReport {
        original: None,
        source: SourceOutcome {
            source: SourceId::parse(MSSQL_FULL_TEXT_POPULATIONS_SOURCE).expect("a valid source identifier"),
            state: SourceState::Unavailable,
            reason: Some(LocalizedText::new(reason.clone())),
        },
        read_complete: false,
        native_rows: None,
        observed_rows: 0,
        title: t!("view.full_text_populations.title"),
        summary: reason.render(),
        limitations: vec![
            t!("view.full_text_populations.limit.point"),
            t!("view.full_text_populations.limit.identity"),
            t!("view.full_text_populations.limit.time"),
        ],
        investigation: t!("view.full_text_populations.investigate"),
        verify: t!("view.full_text_populations.verify"),
        entries: Vec::new(),
    }
}
fn native_pair(key: CatalogKey<'_>, code: Option<i32>, description: &Option<String>) -> Metric {
    Metric::said_text(
        key,
        t!(
            "view.full_text_populations.code_description",
            code = code
                .map(|value| format::digits(value.to_string()))
                .unwrap_or_else(|| t!("view.full_text_populations.unknown")),
            description = description.clone().unwrap_or_else(|| t!("view.full_text_populations.unknown"))
        ),
    )
}
fn quantity(key: CatalogKey<'_>, value: Option<u32>) -> Metric {
    Metric::said_text(
        key,
        value
            .map(|value| format::digits(value.to_string()))
            .unwrap_or_else(|| t!("view.full_text_populations.unknown")),
    )
}
