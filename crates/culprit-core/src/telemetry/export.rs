//! Normalize exported rows and enforce the source's admission rules.
use super::{
    ActivityCaptureHeader, ActivityObservation, CollectionDescription, DefinitionPayload, DiagnosticCheckpointPart,
    FocusedSnapshotHeader, IncidentDatabaseSelector, NativePlanIdentityExt, NativeQueryIdentityExt,
    ObjectDefinitionFact, Observation, ObservationBody, PagedCaptureHeader, PagedSnapshotDescription,
    ResourceMeasurement, ResourceSampleRecord, Result, SampleHistoryHeader, SnapshotCaptureHeader, SnapshotDataset,
    SourceObservation, StateSnapshotDescription, TelemetryRecord, TelemetryStream, canonical_time, invalid_page,
    mssql_pool_operational_candidate, plan_for_profile, require_rule, unscoped_operational_row_fits,
    validate_managed_instance_sample,
};
use crate::locate_error;

impl TelemetryRecord {
    pub(super) fn for_export(&self, source: &CollectionDescription, profile: &crate::Profile) -> Result<Self> {
        require_rule(source.observation.collection().streams().contains(&self.stream()), || {
            locate_error!(invalid_page(), "telemetry.export.stream_allowed")
        })?;
        require_rule(self.definition_payloads().all(|field| field.payload.is_valid()), || {
            locate_error!(invalid_page(), "telemetry.export.definition_payloads_valid")
        })?;
        crate::retained_synthesis::collected_evidence::native_operations::check_declared_row(source, self)?;
        let mut record = self.clone();
        record.normalize_for_source(source, profile)?;
        require_rule(record.is_valid(), || locate_error!(invalid_page(), "telemetry.export.normalized_record_valid"))?;
        Ok(record)
    }

    fn normalize_for_source(&mut self, source: &CollectionDescription, profile: &crate::Profile) -> Result<()> {
        let grammar = profile.grammar();
        match self {
            Self::QueryDefinition(row) => {
                if let DefinitionPayload::Available { text, .. } = &row.sql {
                    row.sql = DefinitionPayload::sql_with_grammar(text, grammar);
                }
                require_rule(row.matches_source(source)?, || {
                    locate_error!(invalid_page(), "telemetry.export.query_definition_matches_source")
                })?;
            }
            Self::PlanDefinition(row) => {
                if let DefinitionPayload::Available { text, .. } = &row.plan {
                    row.plan = crate::telemetry::plan_for_profile(text, profile);
                }
                require_rule(row.id == row.identity.definition_id(source)?, || {
                    locate_error!(invalid_page(), "telemetry.export.plan_definition_id_matches")
                })?;
                require_rule(
                    row.query_definition_id.as_ref().is_none_or(|id| {
                        row.identity.query.definition_id(source).is_ok_and(|expected| *id == expected)
                    }),
                    || locate_error!(invalid_page(), "telemetry.export.plan_query_definition_id_matches"),
                )?;
            }
            Self::ResourceSample(row) => match row {
                ResourceSampleRecord::Portable(measurement) => {
                    measurement.at = canonical_time(&measurement.at)
                        .map_err(|error| locate_error!(error, "telemetry.export.resource_sample_time_valid"))?;
                    validate_resource_sample(measurement, source)?;
                }
                ResourceSampleRecord::ManagedInstance(sample) => {
                    validate_managed_instance_sample(source, sample)?;
                }
            },
            Self::Activity(row) => {
                row.redact_for_grammar(grammar);
                validate_activity(row, source)?;
            }
            Self::DiagnosticCheckpoint(row) => validate_checkpoint(row, source)?,
            Self::Deadlock(row) => {
                row.at = canonical_time(&row.at)
                    .map_err(|error| locate_error!(error, "telemetry.export.deadlock_time_valid"))?;
                row.redact_for_grammar(grammar);
                require_rule(source.observation.events().is_some_and(|history| history.accepts(&row.at)), || {
                    locate_error!(invalid_page(), "telemetry.export.deadlock_matches_history")
                })?;
            }
            Self::Operational(row) => {
                row.body.redact_sample(profile);
                validate_operational(row, source)?;
            }
            Self::ObjectDefinition(row) => {
                *row = row.for_export(profile)?;
                require_rule(
                    source.observation.accepts_snapshot_record(TelemetryStream::ObjectDefinitions, &row.source),
                    || locate_error!(invalid_page(), "telemetry.export.object_stream_and_source_match"),
                )?;
                if let ObjectDefinitionFact::Statement(statement) = &row.fact {
                    require_rule(statement.matches_source(source)?, || {
                        locate_error!(invalid_page(), "telemetry.export.object_statement_matches_source")
                    })?;
                }
                require_rule(row.fact.native_plan_proofs_match(source), || {
                    locate_error!(invalid_page(), "telemetry.export.object_native_plan_proofs_match")
                })?;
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
                require_rule(row.fits_source(source), || {
                    locate_error!(invalid_page(), "telemetry.export.setting_matches_source")
                })?;
            }
            Self::Tuning(row) => {
                row.fact.redact_for_grammar(grammar);
                require_rule(
                    source.observation.accepts_snapshot_record(TelemetryStream::TuningObservations, &row.source),
                    || locate_error!(invalid_page(), "telemetry.export.tuning_stream_and_source_match"),
                )?;
            }
            Self::QueryRuntime(row) => {
                row.canonicalize_instants()
                    .map_err(|error| locate_error!(error, "telemetry.export.runtime_instants_valid"))?;
                require_rule(source.accepts_measurement(&row.key), || {
                    locate_error!(invalid_page(), "telemetry.export.runtime_measurement_matches")
                })?;
                require_rule(row.page_server_reads_match_source(source), || {
                    locate_error!(invalid_page(), "telemetry.export.runtime_page_reads_match")
                })?;
            }
            Self::QueryWaits(row) => {
                require_rule(source.accepts_measurement(&row.key), || {
                    locate_error!(invalid_page(), "telemetry.export.waits_measurement_matches")
                })?;
            }
            Self::CollectorConnection(row) => {
                require_rule(row.fits_source(source), || {
                    locate_error!(invalid_page(), "telemetry.export.collector_connection_matches_source")
                })?;
            }
            Self::DerivedIncident(row) => {
                row.redact_for_grammar(grammar);
                let SourceObservation::DerivedDiagnosis(header) = &source.observation else {
                    return Err(locate_error!(
                        invalid_page(),
                        "telemetry.export.derived_incident_source_is_derived_diagnosis"
                    ));
                };
                require_rule(row.fits_description(header), || {
                    locate_error!(invalid_page(), "telemetry.export.derived_incident_matches_description")
                })?;
                require_rule(row.entry.target_id == source.target.telemetry_id()?, || {
                    locate_error!(invalid_page(), "telemetry.export.derived_incident_target_id_matches")
                })?;
                require_rule(row.entry.target_scope == source.target.measurement_scope(), || {
                    locate_error!(invalid_page(), "telemetry.export.derived_incident_target_scope_matches")
                })?;
                require_rule(IncidentDatabaseSelector::matches_target(&row.database, &source.target), || {
                    locate_error!(invalid_page(), "telemetry.export.derived_incident_database_matches")
                })?;
            }
            Self::DerivedFinding(row) => {
                row.redact_for_grammar(grammar);
                let SourceObservation::DerivedDiagnosis(header) = &source.observation else {
                    return Err(locate_error!(
                        invalid_page(),
                        "telemetry.export.derived_finding_source_is_derived_diagnosis"
                    ));
                };
                require_rule(row.fits_description(header), || {
                    locate_error!(invalid_page(), "telemetry.export.derived_finding_matches_description")
                })?;
                require_rule(IncidentDatabaseSelector::matches_target(&row.database, &source.target), || {
                    locate_error!(invalid_page(), "telemetry.export.derived_finding_database_matches")
                })?;
            }
            Self::DerivedChange(row) => {
                row.redact_for_grammar(grammar);
                let SourceObservation::DerivedDiagnosis(header) = &source.observation else {
                    return Err(locate_error!(
                        invalid_page(),
                        "telemetry.export.derived_change_source_is_derived_diagnosis"
                    ));
                };
                require_rule(row.fits_description(header), || {
                    locate_error!(invalid_page(), "telemetry.export.derived_change_matches_description")
                })?;
                require_rule(IncidentDatabaseSelector::matches_target(&row.database, &source.target), || {
                    locate_error!(invalid_page(), "telemetry.export.derived_change_database_matches")
                })?;
            }
        }
        Ok(())
    }
}

fn validate_resource_sample(row: &ResourceMeasurement, source: &CollectionDescription) -> Result<()> {
    match &source.observation {
        SourceObservation::SampleHistory { header, scope: Some(scope) } => {
            require_rule(scope.accepts_resource_sample(source, header, row), || {
                locate_error!(invalid_page(), "telemetry.export.scoped_resource_sample_matches")
            })?;
        }
        SourceObservation::SampleHistory { header: SampleHistoryHeader::Retained(_), scope: None } => {
            require_rule(source.observation.accepts_sample(&row.at), || {
                locate_error!(invalid_page(), "telemetry.export.retained_resource_sample_in_bounds")
            })?;
        }
        _ => {
            return Err(locate_error!(invalid_page(), "telemetry.export.resource_sample_source_supported"));
        }
    }
    Ok(())
}

fn validate_activity(row: &ActivityObservation, source: &CollectionDescription) -> Result<()> {
    require_rule(source.observation.activity().is_some(), || {
        locate_error!(invalid_page(), "telemetry.export.activity_source_present")
    })?;
    require_rule(row.native_locks_fit_source(source), || {
        locate_error!(invalid_page(), "telemetry.export.activity_locks_match_source")
    })?;
    match &source.observation {
        SourceObservation::Activity { header: Some(ActivityCaptureHeader::FocusedBlocking { result }), .. } => {
            require_rule(result.accepts_row(row), || {
                locate_error!(invalid_page(), "telemetry.export.focused_blocking_row_matches")
            })?;
        }
        SourceObservation::Activity {
            header: Some(ActivityCaptureHeader::SourceRead(_)), scope: Some(scope), ..
        } => {
            require_rule(scope.accepts_activity_row(row), || {
                locate_error!(invalid_page(), "telemetry.export.source_read_activity_row_matches")
            })?;
        }
        SourceObservation::Activity { header: None, scope: None, .. } => {}
        _ => {
            return Err(locate_error!(invalid_page(), "telemetry.export.activity_source_shape_supported"));
        }
    }
    require_rule(row.fits_source_scope(source), || {
        locate_error!(invalid_page(), "telemetry.export.activity_row_matches_scope")
    })?;
    Ok(())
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

impl TelemetryRecord {
    /// Validate a retained row against the original's native snapshot contract without re-exporting it.
    pub fn validate_retained_native_row(&self, source: &CollectionDescription) -> Result<()> {
        crate::retained_synthesis::collected_evidence::native_operations::check_declared_row(source, self)?;
        match self {
            Self::Operational(row) => validate_operational(row, source),
            Self::ObjectDefinition(row) => validate_catalog_dataset(&row.fact, source),
            _ => Ok(()),
        }
    }
}

fn validate_catalog_dataset(fact: &ObjectDefinitionFact, source: &CollectionDescription) -> Result<()> {
    let ObjectDefinitionFact::Engine(fact) = fact else { return Ok(()) };
    let Some(expected) = fact.retained_catalog_dataset() else { return Ok(()) };
    if source.observation.snapshot().is_none_or(|snapshot| snapshot.dataset != expected) {
        return Err(locate_error!(invalid_page(), "telemetry.replay.catalog_dataset_matches"));
    }
    Ok(())
}

fn validate_operational(row: &Observation, source: &CollectionDescription) -> Result<()> {
    require_rule(source.observation.accepts_snapshot_record(row.stream(), &row.source), || {
        locate_error!(invalid_page(), "telemetry.export.operational_stream_and_source_match")
    })?;
    if let Some(result) = row.validate_declared_sample_source(source) {
        return result.map_err(|error| locate_error!(error, "telemetry.export.declared_sample_matches_source"));
    }
    match (&source.observation, &row.body) {
        (SourceObservation::Diagnostics(description), ObservationBody::DiagnosticRevision(revision)) => {
            require_rule(revision.controller_version == description.controller_version, || {
                locate_error!(invalid_page(), "telemetry.export.revision_controller_matches")
            })?;
            require_rule(revision.episode.scope.target.telemetry_id()? == source.target.telemetry_id()?, || {
                locate_error!(invalid_page(), "telemetry.export.revision_target_matches")
            })?;
            require_rule(description.accepts_scope(&revision.episode.scope), || {
                locate_error!(invalid_page(), "telemetry.export.revision_scope_matches")
            })?;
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
            require_rule(fact.fits_current_request_work_source(source), || {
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
            require_rule(fact.fits_maintenance_progress_source(source), || {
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
                header: Some(SnapshotCaptureHeader::SourceRead(header)),
                ..
            }
            | SourceObservation::PagedSnapshot {
                snapshot: PagedSnapshotDescription { dataset, .. },
                header: Some(PagedCaptureHeader::SourceRead(header)),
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
            require_rule(question.accepts_operational(source, row, &header.execution)?, || {
                locate_error!(invalid_page(), "telemetry.export.operational_source_read_row_matches")
            })?;
        }
        (SourceObservation::Snapshot { snapshot, header: None, scope: Some(scope) }, _) => {
            match scope.accepts_scoped_operational_row(source, snapshot, row)? {
                Some(valid) => {
                    require_rule(valid, || {
                        locate_error!(invalid_page(), "telemetry.export.scoped_operational_row_matches")
                    })?;
                }
                None => {
                    require_rule(!mssql_pool_operational_candidate(source), || {
                        locate_error!(invalid_page(), "telemetry.export.scoped_operational_fallback_excludes_pool")
                    })?;
                    require_rule(unscoped_operational_row_fits(row, source)?, || {
                        locate_error!(invalid_page(), "telemetry.export.scoped_operational_fallback_matches")
                    })?;
                }
            }
        }
        (SourceObservation::Snapshot { header: Some(_), scope: Some(_), .. }, _)
        | (SourceObservation::PagedSnapshot { scope: Some(_), .. }, _) => {
            return Err(locate_error!(invalid_page(), "telemetry.export.operational_scope_supported"));
        }
        (
            SourceObservation::Snapshot {
                snapshot: StateSnapshotDescription { dataset: dataset @ SnapshotDataset::Mssql(_), .. },
                header: None,
                scope: None,
            },
            _,
        ) => {
            require_rule(!mssql_pool_operational_candidate(source), || {
                locate_error!(invalid_page(), "telemetry.export.mssql_operational_excludes_pool")
            })?;
            require_rule(dataset.accepts_unscoped_row(row, source)?, || {
                locate_error!(invalid_page(), "telemetry.export.mssql_operational_row_matches_dataset")
            })?;
        }
        _ => {
            require_rule(!mssql_pool_operational_candidate(source), || {
                locate_error!(invalid_page(), "telemetry.export.unscoped_operational_excludes_pool")
            })?;
            require_rule(unscoped_operational_row_fits(row, source)?, || {
                locate_error!(invalid_page(), "telemetry.export.unscoped_operational_row_matches")
            })?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
