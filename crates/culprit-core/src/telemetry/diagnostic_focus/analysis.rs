//! A focused capture selects its interpreter and admission policy together. The collector supplies immutable rows.
use super::{
    DiagnosticCheckpoint, DiagnosticFocusUpdate, analyze_diagnostic_blocking, analyze_diagnostic_current_request_work,
    analyze_diagnostic_own_answer, invalid,
};
use crate::telemetry::RequestFocusPolicy;
use crate::telemetry::{
    ActivityRequestFocus, CollectionDescription, DIAGNOSTIC_CONTROLLER_VERSION, DiagnosticInvestigationIntent,
    DiagnosticOriginalRow, observe_diagnostic_later_read,
};
use culprit_model::error::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::{CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef, own_focus::BuildsOn};

pub struct ReferencedObservation<'a, T> {
    pub reference: &'a DiagnosticEvidenceRef,
    pub observation: &'a T,
}

pub struct FocusedAnalysisInput<'a> {
    /// The poll that the read goes back to, if the read names it.
    pub original_activity: Option<&'a crate::telemetry::ActivityFrameEvidence<'a>>,
    pub source: &'a CollectionDescription,
    pub capture: &'a DiagnosticCaptureRef,
    pub rows: &'a [DiagnosticOriginalRow<'a>],
    pub analyzed_at: &'a str,
    pub intent: Option<&'a DiagnosticInvestigationIntent>,
}

type Interpret = fn(&FocusedAnalysisInput<'_>, &DiagnosticCheckpoint) -> Result<DiagnosticFocusUpdate>;

pub struct FocusedAnalysis {
    interpret: Interpret,
    admits_shared_owner: bool,
    /// The poll of a whole server saw the request, and the answer comes from the same run of that server.
    is_from_its_server: bool,
}

impl FocusedAnalysis {
    fn database(interpret: Interpret) -> Self {
        Self { interpret, admits_shared_owner: false, is_from_its_server: false }
    }

    pub fn admits(&self, target: &CollectionTarget, intent: Option<&DiagnosticInvestigationIntent>) -> bool {
        match target {
            CollectionTarget::Database(_) => true,
            CollectionTarget::Shared(_) => self.is_from_its_server || self.admits_shared_owner && intent.is_some(),
            CollectionTarget::ConfiguredConnection(_) => false,
        }
    }

    /// Without a saved incident, a read can still open one. One that answers a question then changes nothing, and its
    /// caller has said that the history of whoever asked is lost.
    pub fn interpret(
        &self,
        input: &FocusedAnalysisInput<'_>,
        previous: Option<&DiagnosticCheckpoint>,
    ) -> Result<DiagnosticFocusUpdate> {
        let empty;
        let checkpoint = match previous {
            Some(checkpoint) => checkpoint,
            None => {
                empty = DiagnosticCheckpoint {
                    controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
                    target: input.source.target.clone(),
                    input: input.capture.clone(),
                    watches: Default::default(),
                    ended: vec![],
                    recorded: vec![],
                    episodes: Vec::new(),
                };
                &empty
            }
        };
        (self.interpret)(input, checkpoint)
    }
}

impl CollectionDescription {
    /// Select a native observation only after verifying its complete original envelope.
    pub(in crate::telemetry) fn focused_point<'r>(
        &self,
        input: &DiagnosticCaptureRef,
        rows: &[DiagnosticOriginalRow<'r>],
    ) -> Result<Option<ReferencedObservation<'r, crate::Observation>>> {
        if !self.observation.covers_request() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let Some(row) = DiagnosticOriginalRow::point(self, input, rows)? else { return Ok(None) };
        let observation = row.record.operational().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        Ok(Some(ReferencedObservation { reference: row.reference, observation }))
    }

    pub(in crate::telemetry) fn focused_analysis(&self) -> Option<FocusedAnalysis> {
        let is_from_its_server =
            self.answers_about_a_request_of_its_server() || self.looks_again_at_a_poll_of_its_server();
        self.interpreted_answer().map(|analysis| FocusedAnalysis { is_from_its_server, ..analysis })
    }

    fn answers_about_a_request_of_its_server(&self) -> bool {
        let focus = self.diagnostic_focus();
        let request = focus.as_ref().and_then(|focus| focus.activity_participant());
        matches!(self.target, CollectionTarget::Shared(_))
            && request.is_some_and(|request| request.target == self.target && request.matches_capture_scope(self))
    }

    /// It asked for more about everybody in a poll and names that one. Whoever loads the poll compares the two servers, so
    /// this one has to say who it is and since when it runs.
    fn looks_again_at_a_poll_of_its_server(&self) -> bool {
        matches!(&self.target, CollectionTarget::Shared(server) if self.partition.epoch_for_member(server).is_some())
            && self.partition_is_consistent()
            && self.finds_incidents()
    }

    fn interpreted_answer(&self) -> Option<FocusedAnalysis> {
        if self.observation.focused_blocking_result().is_some() {
            return Some(FocusedAnalysis::database(blocking));
        }
        if let Some((_, result)) = self.observation.current_request_work_result() {
            return result
                .focus
                .as_deref()
                .is_some_and(ActivityRequestFocus::is_current_request_work_focus)
                .then(|| FocusedAnalysis::database(current_work));
        }
        let scope = self.own_scope()?;
        if let Some(question) = self.diagnostic_focus() {
            let admits_shared_owner = question.selector().permits_shared_execution();
            return Some(FocusedAnalysis { admits_shared_owner, ..FocusedAnalysis::database(own_answer) });
        }
        // It answers no single incident. What it found can open one for each of its rows.
        scope.built_from().map(|_| FocusedAnalysis::database(later_read))
    }
}

fn current_work(input: &FocusedAnalysisInput<'_>, checkpoint: &DiagnosticCheckpoint) -> Result<DiagnosticFocusUpdate> {
    analyze_diagnostic_current_request_work(
        input.source,
        input.capture,
        input.rows,
        checkpoint,
        input.analyzed_at,
        input.intent,
    )
}

fn blocking(input: &FocusedAnalysisInput<'_>, checkpoint: &DiagnosticCheckpoint) -> Result<DiagnosticFocusUpdate> {
    let rows = crate::telemetry::DiagnosticActivityRow::from_originals(input.rows)?;
    analyze_diagnostic_blocking(input.source, input.capture, &rows, checkpoint, input.analyzed_at, input.intent)
}

fn own_answer(input: &FocusedAnalysisInput<'_>, checkpoint: &DiagnosticCheckpoint) -> Result<DiagnosticFocusUpdate> {
    analyze_diagnostic_own_answer(
        input.source,
        input.capture,
        input.rows,
        checkpoint,
        input.analyzed_at,
        input.intent,
        input.original_activity,
    )
}

fn later_read(input: &FocusedAnalysisInput<'_>, checkpoint: &DiagnosticCheckpoint) -> Result<DiagnosticFocusUpdate> {
    let poll =
        input.original_activity.ok_or_else(|| culprit_model::locate_error!(DeliveryProblem::Integrity.error()))?;
    let update = observe_diagnostic_later_read(
        input.source,
        input.capture,
        input.rows,
        poll,
        Some(checkpoint),
        input.analyzed_at,
        input.intent,
    )?;
    Ok(update.into_commit())
}
