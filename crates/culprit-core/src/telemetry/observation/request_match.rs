//! Ordered admission rules for a source description and its collection request.
use super::{
    ActivityBlockingFocusResult, ActivityCaptureHeader, ActivityRequestFocus, ActivitySnapshotDescription,
    CaptureIdentity, CollectionDescription, CollectionSelection, CollectionStop, DerivedDiagnosisDescription,
    DiagnosticCaptureDescription, DiagnosticCaptureRef, FocusedRequestResult, FocusedSnapshotHeader,
    PagedCaptureHeader, PagedSnapshotDescription, Result, SnapshotCaptureHeader, SnapshotDataset,
    SnapshotSelectionFocus, SourceObservation, SourcePartition, SourceReadExecutionScope, SourceReadFocus,
    SourceReadQuestion, StateSnapshotDescription, TelemetryCollection,
};
use crate::telemetry::{CollectionRequest, invalid_page, require_rule};
use culprit_model::locate_error;
use culprit_protocol::CollectionSubject;
use culprit_protocol::connection_control::CollectorConnectionDescription;
use culprit_protocol::{SampleHistoryHeader, SourceReadHeader, TelemetryRange};

impl CollectionDescription {
    pub fn matches_request(&self, request: &CollectionRequest) -> Result<()> {
        self.validate_request_subject(request)?;
        if let CollectionSelection::SourceRead { focus, execution } = &request.selection {
            return self.matches_source_read_request(request, focus, execution);
        }
        match (&self.observation, &request.selection) {
            (
                SourceObservation::Activity {
                    snapshot,
                    header: Some(ActivityCaptureHeader::FocusedBlocking { result }),
                    ..
                },
                CollectionSelection::Activity { focus: Some(focus) },
            ) => self.matches_focused_blocking(request, snapshot, result, focus),
            (
                SourceObservation::Activity { snapshot, header: None, scope: None },
                CollectionSelection::Activity { focus: None },
            ) => self.matches_plain_activity(request, snapshot),
            (
                SourceObservation::CollectorConnection(description),
                CollectionSelection::CollectorConnection { attempt },
            ) => self.matches_connection_attempt(description, attempt),
            (
                SourceObservation::DerivedDiagnosis(description),
                CollectionSelection::DerivedDiagnosis { analysis_id },
            ) => Self::matches_derived_diagnosis(request, description, analysis_id),
            (
                SourceObservation::Diagnostics(description),
                CollectionSelection::Diagnostics { parent, controller_version, step_id },
            ) => Self::matches_diagnostics(request, description, parent, *controller_version, step_id),
            (SourceObservation::Snapshot { snapshot, header: None, scope: Some(scope) }, _) => {
                if !scope.matches_selection_scope(self, snapshot, request) {
                    return Err(locate_error!(invalid_page(), "telemetry.request.scoped_snapshot_matches"));
                }
                Ok(())
            }
            (
                SourceObservation::Snapshot {
                    snapshot,
                    header: Some(SnapshotCaptureHeader::FocusedRequest(FocusedSnapshotHeader { profile, result })),
                    scope: None,
                },
                CollectionSelection::Snapshot {
                    dataset,
                    source: None,
                    focus: Some(SnapshotSelectionFocus::Request(focus)),
                    target: None,
                    partition: None,
                },
            ) if (*dataset == SnapshotDataset::MaintenanceProgress && profile.is_none())
                || (*dataset == SnapshotDataset::CurrentRequestWork && profile.is_some()) =>
            {
                self.matches_focused_snapshot(request, snapshot, result, focus)
            }
            (
                SourceObservation::Snapshot {
                    snapshot,
                    header:
                        None
                        | Some(
                            SnapshotCaptureHeader::Acquisition { .. }
                            | SnapshotCaptureHeader::LocalResource { .. }
                            | SnapshotCaptureHeader::FileFeed(_),
                        ),
                    scope: None,
                },
                CollectionSelection::Snapshot { dataset, source: None, focus: None, target: None, partition: None },
            ) => self.matches_completed_snapshot(request, snapshot, *dataset),
            (
                SourceObservation::PagedSnapshot {
                    snapshot,
                    header: None | Some(PagedCaptureHeader::Acquisition { .. }),
                    scope: None,
                },
                CollectionSelection::Snapshot { dataset, source: None, focus: None, target: None, partition: None },
            ) => Self::matches_paged_snapshot(snapshot, *dataset),
            _ => self.matches_history_request(request),
        }
    }

    fn validate_request_subject(&self, request: &CollectionRequest) -> Result<()> {
        request.validate().map_err(|_| locate_error!(invalid_page(), "telemetry.request.match_request_valid"))?;
        require_rule(!self.source.is_empty(), || {
            locate_error!(invalid_page(), "telemetry.request.match_source_named")
        })?;
        require_rule(self.partition_is_consistent(), || {
            locate_error!(invalid_page(), "telemetry.request.match_partition_consistent")
        })?;
        require_rule(request.subject.accepts(&self.target), || {
            locate_error!(invalid_page(), "telemetry.request.match_target_accepted")
        })?;
        Ok(())
    }

    fn matches_source_read_request(
        &self,
        request: &CollectionRequest,
        focus: &SourceReadFocus,
        expected: &SourceReadExecutionScope,
    ) -> Result<()> {
        if let SourceObservation::Activity {
            snapshot,
            header: Some(ActivityCaptureHeader::SourceRead(header)),
            scope: Some(scope),
        } = &self.observation
        {
            return self.matches_activity_source_read(request, focus, expected, snapshot, header, scope);
        }
        let (dataset, observed_rows, header) = match &self.observation {
            SourceObservation::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::SourceRead(header)),
                scope: Some(_),
            } => {
                require_rule(self.observation.covers_request(), || {
                    locate_error!(invalid_page(), "telemetry.request.completed_snapshot_read_covers_request")
                })?;
                (snapshot.dataset, snapshot.records, header)
            }
            SourceObservation::PagedSnapshot {
                snapshot,
                header: Some(PagedCaptureHeader::SourceRead(header)),
                scope: Some(_),
            } => {
                require_rule(snapshot.is_valid(), || {
                    locate_error!(invalid_page(), "telemetry.request.paged_snapshot_read_valid")
                })?;
                (snapshot.dataset, 0, header)
            }
            _ => {
                return Err(locate_error!(invalid_page(), "telemetry.request.snapshot_read_shape"));
            }
        };
        require_rule(self.observation.source_read_question() == Some(focus.question), || {
            locate_error!(invalid_page(), "telemetry.request.snapshot_read_question_matches")
        })?;
        require_rule(focus.question.accepts_dataset(dataset), || {
            locate_error!(invalid_page(), "telemetry.request.snapshot_read_dataset_matches")
        })?;
        require_rule(focus.key().ok().as_ref() == Some(&header.focus_key), || {
            locate_error!(invalid_page(), "telemetry.request.snapshot_read_focus_key_matches")
        })?;
        require_rule(expected.accepts_question(focus.question), || {
            locate_error!(invalid_page(), "telemetry.request.snapshot_read_execution_question_matches")
        })?;
        require_rule(expected.matches_context(&header.execution), || {
            locate_error!(invalid_page(), "telemetry.request.snapshot_read_execution_context_matches")
        })?;
        require_rule(expected.matches_target(&self.target), || {
            locate_error!(invalid_page(), "telemetry.request.snapshot_read_execution_target_matches")
        })?;
        require_rule(self.partition == SourcePartition::Target, || {
            locate_error!(invalid_page(), "telemetry.request.snapshot_read_target_partition")
        })?;
        require_rule(observed_rows <= request.budget.max_snapshot_rows, || {
            locate_error!(invalid_page(), "telemetry.request.snapshot_read_row_limit")
        })?;
        Ok(())
    }

    fn matches_activity_source_read(
        &self,
        request: &CollectionRequest,
        focus: &SourceReadFocus,
        expected: &SourceReadExecutionScope,
        snapshot: &ActivitySnapshotDescription,
        header: &SourceReadHeader,
        scope: &crate::facts::EngineFact,
    ) -> Result<()> {
        require_rule(self.observation.source_read_question() == Some(focus.question), || {
            locate_error!(invalid_page(), "telemetry.request.activity_read_question_matches")
        })?;
        require_rule(focus.matches_activity_capture_scope(scope), || {
            locate_error!(invalid_page(), "telemetry.request.activity_read_focus_scope_matches")
        })?;
        require_rule(focus.key().ok().as_ref() == Some(&header.focus_key), || {
            locate_error!(invalid_page(), "telemetry.request.activity_read_focus_key_matches")
        })?;
        self.validate_activity_read_source(snapshot, header, scope)?;
        self.validate_activity_read_coverage()?;
        Self::validate_activity_read_question(expected, focus.question)?;
        require_rule(expected.matches_context(&header.execution), || {
            locate_error!(invalid_page(), "telemetry.request.activity_read_execution_context_matches")
        })?;
        require_rule(expected.matches_target(&self.target), || {
            locate_error!(invalid_page(), "telemetry.request.activity_read_execution_target_matches")
        })?;
        require_rule(expected.partition() == &self.partition, || {
            locate_error!(invalid_page(), "telemetry.request.activity_read_execution_partition_matches")
        })?;
        require_rule(snapshot.coverage.source == self.source, || {
            locate_error!(invalid_page(), "telemetry.request.activity_read_coverage_source_matches")
        })?;
        require_rule(snapshot.observations <= request.budget.max_snapshot_rows, || {
            locate_error!(invalid_page(), "telemetry.request.activity_read_observation_limit")
        })?;
        Ok(())
    }

    fn validate_activity_read_source(
        &self,
        snapshot: &ActivitySnapshotDescription,
        header: &SourceReadHeader,
        scope: &crate::facts::EngineFact,
    ) -> Result<()> {
        require_rule(scope.is_valid_activity_source_read_source(self, snapshot, header), || {
            locate_error!(invalid_page(), "telemetry.request.activity_read_source_valid")
        })
    }

    fn validate_activity_read_coverage(&self) -> Result<()> {
        require_rule(self.observation.covers_request(), || {
            locate_error!(invalid_page(), "telemetry.request.activity_read_covers_request")
        })
    }

    fn validate_activity_read_question(
        expected: &SourceReadExecutionScope,
        question: SourceReadQuestion,
    ) -> Result<()> {
        require_rule(expected.accepts_question(question), || {
            locate_error!(invalid_page(), "telemetry.request.activity_read_execution_question_matches")
        })
    }

    fn matches_focused_blocking(
        &self,
        request: &CollectionRequest,
        snapshot: &ActivitySnapshotDescription,
        result: &ActivityBlockingFocusResult,
        focus: &ActivityRequestFocus,
    ) -> Result<()> {
        require_rule(self.observation.covers_request(), || {
            locate_error!(invalid_page(), "telemetry.request.focused_blocking_covers_request")
        })?;
        require_rule(result.is_valid_source(self, snapshot), || {
            locate_error!(invalid_page(), "telemetry.request.focused_blocking_source_valid")
        })?;
        require_rule(&result.focus == focus, || {
            locate_error!(invalid_page(), "telemetry.request.focused_blocking_focus_matches")
        })?;
        require_rule(request.subject == CollectionSubject::Database, || {
            locate_error!(invalid_page(), "telemetry.request.focused_blocking_database_subject")
        })?;
        require_rule(snapshot.coverage.source == self.source, || {
            locate_error!(invalid_page(), "telemetry.request.focused_blocking_coverage_source_matches")
        })?;
        require_rule(snapshot.observations <= request.budget.max_snapshot_rows, || {
            locate_error!(invalid_page(), "telemetry.request.focused_blocking_observation_limit")
        })?;
        Ok(())
    }

    fn matches_plain_activity(
        &self,
        request: &CollectionRequest,
        snapshot: &ActivitySnapshotDescription,
    ) -> Result<()> {
        require_rule(snapshot.is_valid(), || {
            locate_error!(invalid_page(), "telemetry.request.activity_snapshot_valid")
        })?;
        require_rule(snapshot.coverage.source == self.source, || {
            locate_error!(invalid_page(), "telemetry.request.activity_coverage_source_matches")
        })?;
        require_rule(snapshot.observations <= request.budget.max_snapshot_rows, || {
            locate_error!(invalid_page(), "telemetry.request.activity_observation_limit")
        })?;
        require_rule(
            snapshot.native_rows <= request.budget.max_snapshot_rows
                || snapshot.native_rows == request.budget.max_snapshot_rows.saturating_add(1)
                    && snapshot.coverage.state == culprit_model::coverage::SourceState::Partial
                    && snapshot.coverage.stopped == Some(CollectionStop::RowLimit),
            || locate_error!(invalid_page(), "telemetry.request.activity_native_row_limit"),
        )?;
        Ok(())
    }

    fn matches_connection_attempt(
        &self,
        description: &CollectorConnectionDescription,
        attempt: &CaptureIdentity,
    ) -> Result<()> {
        require_rule(self.connection_attempt_header() == Some(description), || {
            locate_error!(invalid_page(), "telemetry.request.connection_source_matches")
        })?;
        require_rule(&description.attempt == attempt, || {
            locate_error!(invalid_page(), "telemetry.request.connection_attempt_matches")
        })?;
        Ok(())
    }

    fn matches_derived_diagnosis(
        request: &CollectionRequest,
        description: &DerivedDiagnosisDescription,
        analysis_id: &str,
    ) -> Result<()> {
        require_rule(description.is_valid(), || {
            locate_error!(invalid_page(), "telemetry.request.derived_description_valid")
        })?;
        require_rule(description.analysis_id == analysis_id, || {
            locate_error!(invalid_page(), "telemetry.request.derived_analysis_matches")
        })?;
        require_rule(description.counts.total().is_some_and(|rows| rows <= request.budget.max_snapshot_rows), || {
            locate_error!(invalid_page(), "telemetry.request.derived_row_limit")
        })?;
        Ok(())
    }

    fn matches_diagnostics(
        request: &CollectionRequest,
        description: &DiagnosticCaptureDescription,
        parent: &DiagnosticCaptureRef,
        controller_version: u32,
        step_id: &str,
    ) -> Result<()> {
        require_rule(description.is_valid(), || {
            locate_error!(invalid_page(), "telemetry.request.diagnostics_description_valid")
        })?;
        require_rule(&description.parent == parent, || {
            locate_error!(invalid_page(), "telemetry.request.diagnostics_parent_matches")
        })?;
        require_rule(description.controller_version == controller_version, || {
            locate_error!(invalid_page(), "telemetry.request.diagnostics_controller_matches")
        })?;
        require_rule(description.step_id == step_id, || {
            locate_error!(invalid_page(), "telemetry.request.diagnostics_step_matches")
        })?;
        require_rule(
            description.records.saturating_add(description.checkpoint_records) <= request.budget.max_snapshot_rows,
            || locate_error!(invalid_page(), "telemetry.request.diagnostics_row_limit"),
        )?;
        Ok(())
    }

    fn matches_focused_snapshot(
        &self,
        request: &CollectionRequest,
        snapshot: &StateSnapshotDescription,
        result: &FocusedRequestResult,
        focus: &ActivityRequestFocus,
    ) -> Result<()> {
        require_rule(self.observation.covers_request(), || {
            locate_error!(invalid_page(), "telemetry.request.focused_snapshot_covers_request")
        })?;
        require_rule(result.is_valid_source(self, snapshot), || {
            locate_error!(invalid_page(), "telemetry.request.focused_snapshot_source_valid")
        })?;
        require_rule(result.focus.as_deref() == Some(focus), || {
            locate_error!(invalid_page(), "telemetry.request.focused_snapshot_focus_matches")
        })?;
        require_rule(request.subject == CollectionSubject::Database, || {
            locate_error!(invalid_page(), "telemetry.request.focused_snapshot_database_subject")
        })?;
        self.validate_focused_snapshot_target(focus)?;
        require_rule(snapshot.records <= request.budget.max_snapshot_rows, || {
            locate_error!(invalid_page(), "telemetry.request.focused_snapshot_row_limit")
        })?;
        Ok(())
    }

    fn validate_focused_snapshot_target(&self, focus: &ActivityRequestFocus) -> Result<()> {
        require_rule(focus.target.telemetry_id().ok() == self.target.telemetry_id().ok(), || {
            locate_error!(invalid_page(), "telemetry.request.focused_snapshot_target_matches")
        })
    }

    fn matches_completed_snapshot(
        &self,
        request: &CollectionRequest,
        snapshot: &StateSnapshotDescription,
        dataset: SnapshotDataset,
    ) -> Result<()> {
        require_rule(self.observation.covers_request(), || {
            locate_error!(invalid_page(), "telemetry.request.snapshot_covers_request")
        })?;
        require_rule(snapshot.dataset == dataset, || {
            locate_error!(invalid_page(), "telemetry.request.snapshot_dataset_matches")
        })?;
        require_rule(snapshot.records <= request.budget.max_snapshot_rows, || {
            locate_error!(invalid_page(), "telemetry.request.snapshot_row_limit")
        })?;
        Ok(())
    }

    fn matches_paged_snapshot(snapshot: &PagedSnapshotDescription, dataset: SnapshotDataset) -> Result<()> {
        require_rule(snapshot.is_valid(), || locate_error!(invalid_page(), "telemetry.request.paged_snapshot_valid"))?;
        require_rule(snapshot.dataset == dataset, || {
            locate_error!(invalid_page(), "telemetry.request.paged_snapshot_dataset_matches")
        })?;
        Ok(())
    }

    fn matches_history_request(&self, request: &CollectionRequest) -> Result<()> {
        let (from, until) =
            request.bounds().map_err(|_| locate_error!(invalid_page(), "telemetry.request.history_request_bounds"))?;
        let expected = TelemetryRange::TimeWindow { from: from.to_rfc3339(), until: until.to_rfc3339() }.canonical();
        let (start, end) = match (&self.observation, request.collection()) {
            (SourceObservation::QueryHistory(history), TelemetryCollection::QueryHistory) => {
                require_rule(history.is_valid(), || {
                    locate_error!(invalid_page(), "telemetry.request.query_history_valid")
                })?;
                (history.interval.from.as_str(), history.interval.until.as_str())
            }
            (
                SourceObservation::SampleHistory { header: SampleHistoryHeader::Retained(history), scope: None },
                TelemetryCollection::ResourceHistory,
            ) => {
                require_rule(history.is_valid(), || {
                    locate_error!(invalid_page(), "telemetry.request.retained_resource_history_valid")
                })?;
                (history.from.as_str(), history.until.as_str())
            }
            (SourceObservation::SampleHistory { header, scope: Some(scope) }, TelemetryCollection::ResourceHistory) => {
                require_rule(scope.source_history(self, header).is_some(), || {
                    locate_error!(invalid_page(), "telemetry.request.scoped_resource_history_valid")
                })?;
                require_rule(header.expected_records() <= request.budget.max_snapshot_rows, || {
                    locate_error!(invalid_page(), "telemetry.request.scoped_resource_history_row_limit")
                })?;
                (header.from(), header.until())
            }
            (SourceObservation::EventHistory { history, scope: None }, TelemetryCollection::DeadlockHistory) => {
                require_rule(history.is_valid(), || {
                    locate_error!(invalid_page(), "telemetry.request.deadlock_history_valid")
                })?;
                (history.from.as_str(), history.until.as_str())
            }
            _ => {
                return Err(locate_error!(invalid_page(), "telemetry.request.history_collection_matches"));
            }
        };
        require_rule(!self.source.is_empty(), || {
            locate_error!(invalid_page(), "telemetry.request.history_source_named")
        })?;
        require_rule(self.target.is_valid(), || {
            locate_error!(invalid_page(), "telemetry.request.history_target_valid")
        })?;
        require_rule(
            (TelemetryRange::TimeWindow { from: start.to_owned(), until: end.to_owned() }).canonical().ok()
                == expected.ok(),
            || locate_error!(invalid_page(), "telemetry.request.history_window_matches"),
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
