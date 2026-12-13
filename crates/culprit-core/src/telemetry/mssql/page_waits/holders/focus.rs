use super::PageTaskHolderObservation;
use crate::telemetry::{ActivityFrameEvidence, ActivityRequestFocus, SourceObservation};
use crate::telemetry::{CollectionDescription, PageWaitObservation};
use culprit_model::error::Result;
use culprit_model::plan::digest;
use culprit_mssql::request_work::page_waits::{
    MappedPageTarget, MssqlPageTaskWait, PageWaitAddress, focus::TaskSelection,
};
use culprit_protocol::{CollectionStop, DiagnosticEvidenceRef, NativeReadContext};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct PageTaskHolderFocus {
    /// The original request owns its generations. A parallel task need not share its coordinator's wait type.
    pub participant: ActivityRequestFocus,
    pub page: DiagnosticEvidenceRef,
    pub address: PageWaitAddress,
    pub task: MssqlPageTaskWait,
    pub target: Box<MappedPageTarget>,
    pub original_observed_until: String,
}

impl PageTaskHolderFocus {
    fn native_selection(&self) -> Option<TaskSelection<'_>> {
        if !self.participant.is_valid()
            || !TaskSelection::accepts_participant(&self.participant.source, self.participant.original.scope)
        {
            return None;
        }
        TaskSelection::new(
            self.participant.request_origin(),
            &self.page,
            self.address,
            &self.target,
            &self.task,
            &self.original_observed_until,
        )
    }

    pub fn is_valid(&self) -> bool {
        self.native_selection().is_some()
    }

    pub fn key(&self) -> Result<String> {
        self.native_selection().ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        self.encoded_key()
    }

    fn encoded_key(&self) -> Result<String> {
        serde_json::to_vec(&("page-task-holder-focus-v1", self))
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))
    }

    /// Storage authentication is the caller's responsibility. This comparison never replaces the original
    /// task or request with a later sample or assumes that a reused task address has its own generation.
    pub fn matches_page(
        &self,
        source: &CollectionDescription,
        row: &PageWaitObservation,
        reference: &DiagnosticEvidenceRef,
    ) -> bool {
        &self.page == reference
            && crate::telemetry::page_wait_fits_source(row, source)
            && source.target == self.participant.target
            && source.partition == self.participant.partition
            && match &source.observation {
                SourceObservation::Snapshot {
                    header: None,
                    scope:
                        Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::PageWaitTargetsScope {
                            original_activity: Some(activity),
                            ..
                        })),
                    ..
                } => *activity == self.participant.parent.capture_ref(),
                _ => true,
            }
            && source
                .snapshot_read_context()
                .is_ok_and(|context| context.database_writable == self.participant.database_writable)
            && source.captured_range().is_ok_and(|range| range.scope_id == reference.source_scope_id)
            && self.native_selection().is_some_and(|selected| selected.matches_page(row))
    }

    pub fn matches_activity_frame(&self, frame: &ActivityFrameEvidence<'_>) -> bool {
        self.is_valid() && frame.matches_page_activity(&self.participant)
    }

    pub fn accepts_observation(&self, context: &NativeReadContext, row: &PageTaskHolderObservation) -> bool {
        self.native_selection().is_some_and(|selected| {
            self.encoded_key().is_ok_and(|key| key == row.focus_key) && selected.accepts_observation(context, row)
        })
    }
}
