//! Normalize exported rows and enforce the source's admission rules.
use super::{
    CollectionDescription, DiagnosticCheckpointPart, FocusedSnapshotHeader, Observation, ObservationBody,
    PagedCaptureHeader, PagedSnapshotDescription, Result, SnapshotCaptureHeader, SourceObservation,
    StateSnapshotDescription, TelemetryRecord, invalid_page, require_rule, unscoped_operational_row_fits,
};
use crate::telemetry::WaitCounterBinding;
use culprit_model::locate_error;
use culprit_model::{plan::DefinitionPayload, time::canonical_time};
use culprit_protocol::source_read::ReadQuestion;
use culprit_protocol::{TelemetryStream, activity::ActivityFrameSource};

impl TelemetryRecord {
    pub(super) fn into_export(
        mut self,
        source: &CollectionDescription,
        profile: &culprit_model::Profile,
    ) -> Result<Self> {
        self.require_declaration(source)?;
        self.normalize_for_source(source, profile)?;
        self.require_valid_record()?;
        Ok(self)
    }

    /// Retained originals have already been normalized. Check their authority
    /// without re-exporting, redacting or modifying the authenticated payload.
    pub fn validate_retained_native_row(&self, source: &CollectionDescription) -> Result<()> {
        self.require_declaration(source)?;
        self.require_source(source)?;
        self.require_valid_record()
    }

    fn require_valid_record(&self) -> Result<()> {
        require_rule(self.is_valid(), || locate_error!(invalid_page(), "telemetry.export.normalized_record_valid"))
    }

    fn require_declaration(&self, source: &CollectionDescription) -> Result<()> {
        require_rule(source.observation.collection().streams().contains(&self.stream()), || {
            locate_error!(invalid_page(), "telemetry.export.stream_allowed")
        })?;
        require_rule(self.definition_payloads().all(|field| field.payload.is_valid()), || {
            locate_error!(invalid_page(), "telemetry.export.definition_payloads_valid")
        })?;
        crate::retained_synthesis::collected_evidence::native_operations::check_declared_row(source, self)
    }

    pub(super) fn normalize_for_source(
        &mut self,
        source: &CollectionDescription,
        profile: &culprit_model::Profile,
    ) -> Result<()> {
        let grammar = profile.grammar();
        match self {
            Self::QueryDefinition(row) => row.sql.redact_for_grammar(grammar),
            Self::PlanDefinition(row) => {
                if let DefinitionPayload::Available { text, .. } = &row.plan {
                    row.plan = crate::telemetry::plan_for_profile(text, profile);
                }
            }
            Self::ResourceSample(row) => row.canonicalize_instant()?,
            Self::Activity(row) => row.redact_for_grammar(grammar),
            Self::Deadlock(row) => {
                row.at = canonical_time(&row.at)
                    .map_err(|error| locate_error!(error, "telemetry.export.deadlock_time_valid"))?;
                row.redact_in(profile);
            }
            Self::Operational(row) => row.body.redact_sample(profile),
            Self::ObjectDefinition(row) => row.normalize_for_export(profile)?,
            Self::Tuning(row) => row.fact.redact_for_grammar(grammar),
            Self::QueryRuntime(row) => row
                .canonicalize_instants()
                .map_err(|error| locate_error!(error, "telemetry.export.runtime_instants_valid"))?,
            Self::DerivedIncident(row) => row.redact_for_grammar(grammar)?,
            Self::DerivedFinding(row) => row.redact_for_profile(profile)?,
            Self::DerivedChange(row) => row.redact_for_grammar(grammar),
            Self::DiagnosticCheckpoint(_)
            | Self::WaitCounter(_)
            | Self::Replication(_)
            | Self::Setting(_)
            | Self::QueryWaits(_)
            | Self::CollectorConnection(_) => {}
        }
        self.require_source(source)
    }

    fn require_source(&self, source: &CollectionDescription) -> Result<()> {
        match self {
            Self::QueryDefinition(row) => require_rule(row.matches_source(source)?, || {
                locate_error!(invalid_page(), "telemetry.export.query_definition_matches_source")
            })?,
            Self::PlanDefinition(row) => row.require_source(source)?,
            Self::ResourceSample(row) => row.require_source(source)?,
            Self::Activity(row) => source.validate_activity_row(row)?,
            Self::DiagnosticCheckpoint(row) => validate_checkpoint(row, source)?,
            Self::Deadlock(row) => {
                require_rule(source.observation.events().is_some_and(|history| history.accepts(&row.at)), || {
                    locate_error!(invalid_page(), "telemetry.export.deadlock_matches_history")
                })?
            }
            Self::Operational(row) => {
                let samples = crate::engines::native_spec_for_id(&source.target.engine()).samples();
                validate_operational(row, source, samples)?;
            }
            Self::ObjectDefinition(row) => {
                super::catalog::BoundPlan::bind(row, source)?;
            }
            Self::WaitCounter(row) => {
                require_rule(row.fits_source(source), || {
                    locate_error!(invalid_page(), "telemetry.export.wait_counter_matches_source")
                })?;
                require_rule(row.is_valid_for(source.target.engine()), || {
                    locate_error!(invalid_page(), "telemetry.export.wait_counter_valid_for_engine")
                })?;
                require_rule(
                    source.observation.accepts_snapshot_record(TelemetryStream::WaitCounterSamples, &row.source),
                    || locate_error!(invalid_page(), "telemetry.export.wait_counter_stream_and_source_match"),
                )?;
            }
            Self::Replication(row) => {
                require_rule(
                    source.observation.accepts_snapshot_record(TelemetryStream::ReplicationSamples, &row.source),
                    || locate_error!(invalid_page(), "telemetry.export.replication_stream_and_source_match"),
                )?;
                require_rule(row.fits_source(source), || {
                    locate_error!(invalid_page(), "telemetry.export.replication_matches_source")
                })?;
            }
            Self::Setting(row) => {
                require_rule(
                    source.observation.accepts_snapshot_record(TelemetryStream::SettingObservations, &row.source),
                    || locate_error!(invalid_page(), "telemetry.export.setting_stream_and_source_match"),
                )?;
                require_rule(source.accepts_setting(row), || {
                    locate_error!(invalid_page(), "telemetry.export.setting_matches_source")
                })?;
            }
            Self::Tuning(row) => {
                require_rule(
                    source.observation.accepts_snapshot_record(TelemetryStream::TuningObservations, &row.source),
                    || locate_error!(invalid_page(), "telemetry.export.tuning_stream_and_source_match"),
                )?;
            }
            Self::QueryRuntime(row) => {
                require_rule(source.accepts_measurement(&row.key), || {
                    locate_error!(invalid_page(), "telemetry.export.runtime_measurement_matches")
                })?;
                require_rule(
                    crate::engines::native_spec_for_id(&source.target.engine())
                        .query_history()
                        .page_reads_match(row, source.query_history()),
                    || locate_error!(invalid_page(), "telemetry.export.runtime_page_reads_match"),
                )?;
            }
            Self::QueryWaits(row) => {
                require_rule(source.accepts_measurement(&row.key), || {
                    locate_error!(invalid_page(), "telemetry.export.waits_measurement_matches")
                })?;
            }
            Self::CollectorConnection(row) => {
                require_rule(source.accepts_connection_attempt(row), || {
                    locate_error!(invalid_page(), "telemetry.export.collector_connection_matches_source")
                })?;
            }
            Self::DerivedIncident(row) => SourceObservation::require_incident(source, row)?,
            Self::DerivedFinding(row) => SourceObservation::require_finding(source, row)?,
            Self::DerivedChange(row) => SourceObservation::require_change(source, row)?,
        }
        Ok(())
    }
}

fn validate_checkpoint(row: &DiagnosticCheckpointPart, source: &CollectionDescription) -> Result<()> {
    let SourceObservation::Diagnostics(description) = &source.observation else {
        return Err(locate_error!(invalid_page(), "telemetry.export.checkpoint_source_is_diagnostics"));
    };
    require_rule(row.is_valid(), || locate_error!(invalid_page(), "telemetry.export.checkpoint_valid"))?;
    require_rule(row.target == source.target, || {
        locate_error!(invalid_page(), "telemetry.export.checkpoint_target_matches")
    })?;
    require_rule(row.input == description.parent, || {
        locate_error!(invalid_page(), "telemetry.export.checkpoint_parent_matches")
    })?;
    require_rule(row.controller_version == description.controller_version, || {
        locate_error!(invalid_page(), "telemetry.export.checkpoint_controller_matches")
    })?;
    require_rule(row.episodes.iter().all(|episode| description.accepts_scope(&episode.scope)), || {
        locate_error!(invalid_page(), "telemetry.export.checkpoint_scopes_match")
    })?;
    Ok(())
}

pub(super) fn validate_operational(
    row: &Observation,
    source: &CollectionDescription,
    samples: &dyn crate::NativeSamples,
) -> Result<()> {
    require_rule(source.observation.accepts_snapshot_record(row.stream(), &row.source), || {
        locate_error!(invalid_page(), "telemetry.export.operational_stream_and_source_match")
    })?;
    // Export and replay both require the selected registration to have admitted this exact typed row.
    if !matches!(row.body, ObservationBody::DeclaredSample(_)) {
        require_rule(source.accepts_cache_point(row), || {
            locate_error!(invalid_page(), "telemetry.export.cached_sample_matches")
        })?;
        if let ObservationBody::Engine(fact) = &row.body {
            fact.require_catalog_dataset(source.observation.snapshot_dataset())?;
        }
        match (&source.observation, &row.body) {
            (SourceObservation::Diagnostics(description), ObservationBody::DiagnosticRevision(revision)) => {
                description.validate_revision(&source.target, revision)?;
            }
            (SourceObservation::Diagnostics(_), _) | (_, ObservationBody::DiagnosticRevision(_)) => {
                return Err(locate_error!(invalid_page(), "telemetry.export.diagnostic_revision_matches_source_kind"));
            }
            (
                SourceObservation::Snapshot {
                    header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: Some(_), .. })),
                    scope: None,
                    ..
                },
                ObservationBody::Engine(fact),
            ) => {
                require_rule(fact.is_current_request_work(), || {
                    locate_error!(invalid_page(), "telemetry.export.current_request_work_fact_kind")
                })?;
                require_rule(row.fits_current_request_work_source(source), || {
                    locate_error!(invalid_page(), "telemetry.export.current_request_work_matches_source")
                })?;
            }
            (
                SourceObservation::Snapshot {
                    header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: Some(_), .. })),
                    ..
                },
                _,
            ) => {
                return Err(locate_error!(invalid_page(), "telemetry.export.current_request_work_row_shape"));
            }
            (
                SourceObservation::Snapshot {
                    header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: None, .. })),
                    scope: None,
                    ..
                },
                ObservationBody::Engine(fact),
            ) => {
                require_rule(fact.is_maintenance_progress_sample(), || {
                    locate_error!(invalid_page(), "telemetry.export.maintenance_progress_fact_kind")
                })?;
                require_rule(row.maintenance_progress_fits(source), || {
                    locate_error!(invalid_page(), "telemetry.export.maintenance_progress_matches_source")
                })?;
            }
            (
                SourceObservation::Snapshot {
                    header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile: None, .. })),
                    ..
                },
                _,
            ) => {
                return Err(locate_error!(invalid_page(), "telemetry.export.maintenance_progress_row_shape"));
            }
            (
                SourceObservation::Snapshot {
                    snapshot: StateSnapshotDescription { dataset, .. },
                    header: Some(SnapshotCaptureHeader::SourceRead(_)),
                    ..
                }
                | SourceObservation::PagedSnapshot {
                    snapshot: PagedSnapshotDescription { dataset, .. },
                    header: Some(PagedCaptureHeader::SourceRead(_)),
                    ..
                },
                _,
            ) => {
                let question = source.observation.source_read_question().ok_or_else(|| {
                    locate_error!(invalid_page(), "telemetry.export.operational_source_read_question_present")
                })?;
                require_rule(question.accepts_dataset(*dataset), || {
                    locate_error!(invalid_page(), "telemetry.export.operational_source_read_dataset_matches")
                })?;
                require_rule(question.accepts_operational(source, row, samples)?, || {
                    locate_error!(invalid_page(), "telemetry.export.operational_source_read_row_matches")
                })?;
            }
            (SourceObservation::Snapshot { snapshot, header: None, scope: Some(scope) }, _) => {
                validate_scoped_operational(source, snapshot, scope, row, samples)?;
            }
            (SourceObservation::Snapshot { header: Some(_), scope: Some(_), .. }, _)
            | (SourceObservation::PagedSnapshot { scope: Some(_), .. }, _) => {
                return Err(locate_error!(invalid_page(), "telemetry.export.operational_scope_supported"));
            }
            _ => {
                require_rule(!source.requires_operational_scope(), || {
                    locate_error!(invalid_page(), "telemetry.export.unscoped_operational_excludes_pool")
                })?;
                let accepted = unscoped_operational_row_fits(row, source, samples)?;
                require_rule(accepted, || {
                    locate_error!(invalid_page(), "telemetry.export.unscoped_operational_row_matches")
                })?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;

/// A retained operational population has the same typed scope as the live export.
/// Population counts and native row keys do not establish which payload was measured.
fn validate_scoped_operational(
    source: &CollectionDescription,
    snapshot: &StateSnapshotDescription,
    scope: &crate::facts::EngineFact,
    row: &Observation,
    samples: &dyn crate::NativeSamples,
) -> Result<()> {
    match scope.accepts_scoped_operational_row(source, snapshot, row)? {
        Some(valid) => {
            require_rule(valid, || locate_error!(invalid_page(), "telemetry.export.scoped_operational_row_matches"))?;
        }
        None => {
            require_rule(!source.requires_operational_scope(), || {
                locate_error!(invalid_page(), "telemetry.export.scoped_operational_fallback_excludes_pool")
            })?;
            require_rule(unscoped_operational_row_fits(row, source, samples)?, || {
                locate_error!(invalid_page(), "telemetry.export.scoped_operational_fallback_matches")
            })?;
        }
    }
    Ok(())
}
