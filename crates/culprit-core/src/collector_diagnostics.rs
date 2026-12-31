//! Native diagnostic interpretation for authenticated Collector input.

use crate::telemetry::diagnostic_custody::{DiagnosticRoute, diagnostic_route};
use crate::telemetry::*;
use culprit_checks::blocking::{EarlierRuns, OnThisServer, RunLimits};
use culprit_model::{
    Result,
    error_detail::{CollectionStop, DeliveryProblem},
    locate_error,
};
use culprit_protocol::blocking::ShortWait;
use culprit_protocol::collector_diagnostics::touched_by;
use culprit_protocol::{DiagnosisRefusal, DiagnosticCaptureRef, DiagnosticEvidenceRef, capture_id};
use std::collections::{BTreeMap, BTreeSet};

pub type DiagnosticUpdate =
    culprit_protocol::collector_diagnostics::DiagnosticUpdate<DiagnosticEpisode, DiagnosticInvestigationIntent>;

/// The update to commit, and everything that it is missing because a part of the sample couldn't be used.
pub struct Diagnosis {
    pub update: DiagnosticUpdate,
    pub refusals: BTreeSet<DiagnosisRefusal>,
    /// What the poll saw below the limits of an incident.
    pub short_waits: Vec<ShortWait>,
}

impl From<DiagnosticUpdate> for Diagnosis {
    fn from(update: DiagnosticUpdate) -> Self {
        Self { update, refusals: BTreeSet::new(), short_waits: Vec::new() }
    }
}

pub struct DiagnosticAnalysisInput<'a> {
    /// Authenticated by the storage owner for observations tied to an earlier activity frame.
    pub original_activity: Option<&'a ActivityFrameEvidence<'a>>,
    pub source: &'a CollectionDescription,
    pub parent: &'a DiagnosticCaptureRef,
    pub controller_version: u32,
    pub investigation: Option<&'a DiagnosticInvestigationLineage>,
    pub rows: &'a [DiagnosticOriginalRow<'a>],
    pub checkpoint: Option<&'a DiagnosticCheckpoint>,
    /// The last evidence of every closed group in this sample, or None for a new one. A group that isn't listed is known
    /// to the archive, but its evidence is lost.
    pub original_history: Option<&'a BTreeMap<String, Option<DiagnosticEvidenceRef>>>,
    pub historical_episodes: &'a [DiagnosticEpisode],
    pub counter_predecessors: &'a [CounterIncidentFrame],
    pub replication_predecessors: &'a [ReplicationHistoryFrame],
    /// What else this collector watches on the server that was read. `None` if nothing depends on it, or if the server
    /// didn't prove which one it is.
    pub on_this_server: Option<&'a OnThisServer<DiagnosticEpisode>>,
}

impl DiagnosticAnalysisInput<'_> {
    /// The work of this poll whose earlier runs [`Self::analyze`] needs to know. Empty for any other capture.
    pub fn runs_to_look_up(&self) -> Result<BTreeSet<EarlierRuns>> {
        if !matches!(diagnostic_route(self.source, self.investigation)?, Some(DiagnosticRoute::Activity)) {
            return Ok(BTreeSet::new());
        }
        let Some(poll) = self.source.observation.activity() else { return Ok(BTreeSet::new()) };
        let at = culprit_model::UtcInstant::parse(&poll.at)
            .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?;
        let rows = DiagnosticActivityRow::from_originals(self.rows)?;
        let scope = self.source.diagnostic_scope()?;
        let before = self.checkpoint.and_then(|checkpoint| checkpoint.watches.of(&scope));
        Ok(culprit_checks::blocking::runs_to_look_up(rows.iter().map(|row| row.observation), before, &at))
    }

    fn step_id(&self, limits: RunLimits<'_>, route: &DiagnosticRoute<'_>) -> Result<String> {
        capture_id(&(
            "diagnostic-analysis-v1",
            self.controller_version,
            self.parent,
            self.checkpoint,
            self.original_history,
            self.historical_episodes,
            matches!(route, DiagnosticRoute::Activity).then(|| {
                (
                    limits.policy,
                    limits.known().map(|known| {
                        known.iter().map(|(run, usual)| (&run.key, run.began.0, usual)).collect::<Vec<_>>()
                    }),
                )
            }),
            self.on_this_server,
        ))
    }

    pub fn analyze<'l>(self, limits: impl Into<RunLimits<'l>>, analyzed_at: &str) -> Result<Diagnosis> {
        let limits = limits.into();
        if self.controller_version != DIAGNOSTIC_CONTROLLER_VERSION {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let route = diagnostic_route(self.source, self.investigation)?
            .ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
        let step_id = self.step_id(limits, &route)?;
        let mut history_missing = false;
        let update = match route {
            DiagnosticRoute::Activity => {
                let rows = DiagnosticActivityRow::from_originals(self.rows)?;
                let limits = (limits, self.on_this_server);
                observe_one_of_several(self.source, self.parent, &rows, self.checkpoint, limits, analyzed_at)?
                    .into_commit()
            }
            DiagnosticRoute::Focused(analysis, intent) => analysis.interpret(
                &FocusedAnalysisInput {
                    original_activity: self.original_activity,
                    source: self.source,
                    capture: self.parent,
                    rows: self.rows,
                    analyzed_at,
                    intent,
                },
                self.checkpoint,
            )?,
            DiagnosticRoute::RecordedExecution => {
                let previous = self.checkpoint.ok_or_else(|| locate_error!(DeliveryProblem::Conflict.error()))?;
                DiagnosticCheckpoint::check_observation(Some(previous), &self.source.target, self.parent, analyzed_at)?;
                let (watches, ended, recorded) = previous.remembered();
                let (target, episodes) = (&previous.target, previous.episodes.clone());
                DiagnosticFocusUpdate::publish(target, self.parent, watches, ended, recorded, episodes, Vec::new())?
            }
            DiagnosticRoute::Original(_) => {
                let original = DiagnosticOriginalEvidence::new(self.source, self.parent, self.rows)?
                    .with_history(self.checkpoint, self.replication_predecessors)?
                    .with_counter_predecessors(self.checkpoint, self.counter_predecessors)?
                    .beside(self.on_this_server);
                // Only the reads before this one show what a counter says, so its groups are known by now and not earlier.
                if let Some(history) = self.original_history {
                    history_missing = original.lacks_history(|group| history.contains_key(group))?;
                }
                original.observe(self.checkpoint, self.historical_episodes, analyzed_at)?.into_commit()
            }
            // The result needs its original basis, which only the source-read path can supply.
            DiagnosticRoute::SourceRead => return Err(locate_error!(CollectionStop::InvalidPage.error())),
        };
        // An earlier incident that this sample can't be compared with isn't part of the update.
        let touched = touched_by(&update.revisions);
        Ok(Diagnosis {
            short_waits: update.short_waits,
            refusals: update
                .refusals
                .into_iter()
                .chain(history_missing.then_some(DiagnosisRefusal::HistoryMissing))
                .collect(),
            update: DiagnosticUpdate {
                step_id,
                analyzed_at: culprit_model::UtcInstant::parse(analyzed_at)
                    .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?,
                historical_episodes: self
                    .historical_episodes
                    .iter()
                    .filter(|episode| touched.contains(episode.id.as_str()))
                    .cloned()
                    .collect(),
                revisions: update.revisions,
                checkpoint: update.checkpoint,
            },
        })
    }
}
