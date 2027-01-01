//! What a question does on a server that hides when it was started.
use super::SameAs;
use crate::{
    CollectionStop, NativeReadContext, SourcePartition,
    collector_fleet::{DiagnosticAnalysisIssue, MissingIdentity},
    invalid_page,
};
use culprit_model::{Result, UtcInstant, coverage::HiddenStart, error::SourceRefusal, locate_error};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Part of the place of a question. The answer comes from the same server, and nobody knows whether that was started again
/// since the report.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum WithoutStart {
    /// The question is about the run of the report, so an answer has to show that the server was already running then.
    SameRun {
        at: UtcInstant,
        /// So many answers to the question couldn't show it so far.
        unproven: u32,
    },
    /// The question is about a request. The engine has to say that a session is known there without the start.
    SameRequest,
    /// The question is about what the database keeps.
    SameDatabase,
}

impl WithoutStart {
    /// `None` for a server that says when it was started. It fails if more than that is hidden. Only what a database keeps
    /// needs no server: one alone takes its writes, so its own ID says whose rows these are.
    pub(crate) fn of(needs: SameAs, read: &NativeReadContext) -> Result<Option<Self>> {
        if needs == SameAs::Database && read.names_only_its_database() && read.database_writable == Some(true) {
            return Ok(Some(Self::SameDatabase));
        }
        if read.partition.is_qualified() {
            return Ok(None);
        }
        if read.partition.hidden_part() != Some(MissingIdentity::Epoch) {
            return Err(locate_error!(invalid_page()));
        }
        Ok(Some(match needs {
            SameAs::Run => Self::SameRun { at: UtcInstant::parse(&read.observed_from)?, unproven: 0 },
            SameAs::Request => Self::SameRequest,
            SameAs::Database => Self::SameDatabase,
        }))
    }

    /// Whether these two say together which server this is, and what is missing about its run.
    pub(crate) fn completes(this: Option<&Self>, partition: &SourcePartition) -> bool {
        match partition {
            SourcePartition::InstanceLocal { member: Some(_), epoch } => epoch.is_some() == this.is_none(),
            SourcePartition::Target => this == Some(&Self::SameDatabase),
            SourcePartition::InstanceLocal { member: None, .. } => false,
        }
    }

    /// Whether an answer with this start is from the run that the question is about. A server that says its start has
    /// nothing to show here, because the start is in the name of its run.
    fn is_shown_by(this: Option<&Self>, start: Option<&HiddenStart>) -> bool {
        match this {
            None => start.is_none(),
            Some(Self::SameRun { at, .. }) => start.is_some_and(|start| start.ran_through_since(at)),
            Some(Self::SameRequest) => start.is_some(),
            Some(Self::SameDatabase) => true,
        }
    }

    /// Why this isn't the answer: another place gave it, or nobody knows whether it's still the run of the report. The
    /// server has said which right would show that.
    pub(crate) fn check(this: Option<&Self>, is_place: bool, start: Option<&HiddenStart>) -> Result<()> {
        if is_place && Self::is_shown_by(this, start) {
            return Ok(());
        }
        Err(match (this, start) {
            (Some(Self::SameRun { at, unproven }), Some(start)) if is_place => {
                SourceRefusal::unproven_run(&start.answer, at, *unproven).into_error()
            }
            _ => CollectionStop::SourceChanged.error(),
        })
    }

    pub(crate) fn allows(this: Option<&Self>, needs: SameAs) -> bool {
        match this {
            None => true,
            Some(Self::SameRun { .. }) => needs == SameAs::Run,
            Some(Self::SameRequest) => needs == SameAs::Request,
            Some(Self::SameDatabase) => needs == SameAs::Database,
        }
    }

    /// The report that the question is about showed the trouble at this time, and `before` is why it has no answer so far.
    pub(crate) fn since(this: &mut Option<Self>, report: &UtcInstant, before: Option<&DiagnosticAnalysisIssue>) {
        if let Some(Self::SameRun { at, unproven }) = this {
            at.clone_from(report);
            *unproven = before.map_or(0, DiagnosticAnalysisIssue::unproven_answers);
        }
    }
}
