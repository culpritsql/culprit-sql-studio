//! A focused capture selects its interpreter and admission policy together. The collector supplies immutable rows.
use super::{
    DiagnosticCheckpoint, DiagnosticFocusUpdate, analyze_diagnostic_blocking, analyze_diagnostic_current_request_work,
    invalid,
};
use crate::telemetry::RequestFocusPolicy;
use crate::telemetry::{
    ActivityRequestFocus, CollectionDescription, DIAGNOSTIC_CONTROLLER_VERSION, DiagnosticInvestigationIntent,
    DiagnosticOriginalRow, SourceObservation, TelemetryRecord,
};
use culprit_model::error::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_protocol::collector_diagnostics::RetainedRoute;
use culprit_protocol::{CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef};

pub struct ReferencedObservation<'a, T> {
    pub reference: &'a DiagnosticEvidenceRef,
    pub observation: &'a T,
}

pub struct FocusedAnalysisInput<'a> {
    pub original_activity: Option<&'a crate::telemetry::ActivityFrameEvidence<'a>>,
    pub source: &'a CollectionDescription,
    pub capture: &'a DiagnosticCaptureRef,
    pub rows: &'a [DiagnosticOriginalRow<'a>],
    pub analyzed_at: &'a str,
    pub intent: Option<&'a DiagnosticInvestigationIntent>,
}

impl<'a> FocusedAnalysisInput<'a> {
    pub(super) fn observations<T>(
        &self,
        select: impl Fn(&'a TelemetryRecord) -> Option<&'a T>,
    ) -> Result<Vec<ReferencedObservation<'a, T>>> {
        self.rows
            .iter()
            .map(|row| {
                let observation = select(row.record).ok_or_else(|| culprit_model::locate_error!(invalid()))?;
                Ok(ReferencedObservation { reference: row.reference, observation })
            })
            .collect()
    }
}

type Interpret = fn(&FocusedAnalysisInput<'_>, &DiagnosticCheckpoint) -> Result<DiagnosticFocusUpdate>;

pub struct FocusedAnalysis<'a> {
    retained: Option<RetainedRoute<'a>>,
    interpret: Interpret,
    prior: PriorEpisode,
    admits_shared_owner: bool,
    admits_database: bool,
}

#[derive(Clone, Copy)]
pub(super) enum PriorEpisode {
    Required,
    Optional,
}

impl<'a> FocusedAnalysis<'a> {
    pub(super) fn with_retained(mut self, route: RetainedRoute<'a>) -> Self {
        self.retained = Some(route);
        self
    }

    pub(crate) fn retained_route(&self) -> Option<RetainedRoute<'a>> {
        self.retained
    }

    pub(super) fn database(interpret: Interpret, prior: PriorEpisode) -> Self {
        Self { interpret, prior, retained: None, admits_shared_owner: false, admits_database: true }
    }
    pub(super) fn with_shared_owner(mut self) -> Self {
        self.admits_shared_owner = true;
        self
    }
    pub fn admits(&self, target: &CollectionTarget, intent: Option<&DiagnosticInvestigationIntent>) -> bool {
        match target {
            CollectionTarget::Database(_) => self.admits_database,
            CollectionTarget::Shared(_) => self.admits_shared_owner && intent.is_some(),
            CollectionTarget::ConfiguredConnection(_) => false,
        }
    }

    pub fn interpret(
        &self,
        input: &FocusedAnalysisInput<'_>,
        previous: Option<&DiagnosticCheckpoint>,
    ) -> Result<DiagnosticFocusUpdate> {
        let empty;
        let checkpoint = match (previous, self.prior) {
            (Some(checkpoint), _) => checkpoint,
            (None, PriorEpisode::Required) => return Err(DeliveryProblem::Conflict.error()),
            (None, PriorEpisode::Optional) => {
                empty = DiagnosticCheckpoint {
                    controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
                    target: input.source.target.clone(),
                    input: input.capture.clone(),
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

    pub fn retained_diagnostic_route(&self) -> Option<RetainedRoute<'_>> {
        self.focused_analysis()?.retained_route()
    }

    pub fn focused_analysis(&self) -> Option<FocusedAnalysis<'_>> {
        if self.observation.focused_blocking_result().is_some() {
            return Some(FocusedAnalysis::database(blocking, PriorEpisode::Optional));
        }
        if let Some((_, _, result)) = self.observation.current_request_work_result() {
            let mut analysis = FocusedAnalysis::database(current_work, PriorEpisode::Required);
            analysis.admits_database =
                result.focus.as_deref().is_some_and(ActivityRequestFocus::is_current_request_work_focus);
            return Some(analysis);
        }
        match &self.observation {
            SourceObservation::Snapshot { header: None, scope: Some(scope), .. } => scope.focused_analysis(),
            _ => None,
        }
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
    let rows = input.observations(TelemetryRecord::activity_observation)?;
    analyze_diagnostic_blocking(input.source, input.capture, &rows, checkpoint, input.analyzed_at, input.intent)
}
