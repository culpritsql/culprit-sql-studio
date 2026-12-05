//! Source-owned interpretation of an authenticated diagnostic input. Storage retains the commit witness.

use crate::DiagnosticCaptureRef;
use culprit_model::Result;

pub trait DiagnosticDomain: Sized {
    const CONTROLLER_VERSION: u32;
    const MAX_INPUTS: u32;

    type CounterPredecessor;
    type ReplicationPredecessor;
    type Source;
    type Intent;
    type State;
    type History;
    type Episode;
    type Revision;
    type Policy;

    fn is_source_read_result(source: &Self::Source) -> bool;
    fn retained_route(source: &Self::Source) -> Option<RetainedRoute<'_>>;
}

pub trait DiagnosticAnalysis<'a>: DiagnosticDomain {
    type Original: 'a;

    fn analyze(
        input: DiagnosticAnalysisInput<'a, Self, Self::Original>,
        policy: &Self::Policy,
        analyzed_at: &str,
    ) -> Result<DiagnosticUpdate<Self>>;
}

pub struct DiagnosticAnalysisInput<'a, Domain: DiagnosticDomain, Original> {
    pub source: &'a Domain::Source,
    pub parent: &'a DiagnosticCaptureRef,
    pub controller_version: u32,
    pub investigation: Option<&'a Domain::Intent>,
    pub rows: &'a [Original],
    pub checkpoint: Option<&'a Domain::State>,
    pub original_history: Option<&'a Domain::History>,
    pub historical_episodes: &'a [Domain::Episode],
    pub counter_predecessors: &'a [Domain::CounterPredecessor],
    pub replication_predecessors: &'a [Domain::ReplicationPredecessor],
}

pub struct DiagnosticUpdate<Domain: DiagnosticDomain> {
    pub step_id: String,
    pub analyzed_at: String,
    pub revisions: Vec<Domain::Revision>,
    pub historical_episodes: Vec<Domain::Episode>,
    pub checkpoint: Domain::State,
}

/// Work selected by an authenticated native observation. The queue opens no database connection.
pub enum RetainedRoute<'a> {
    VerifyParents,
    AnalyzeTasks(&'a DiagnosticCaptureRef),
    AttachContext,
    QualifyQuestions,
}

/// One queue owned by the host. A successful turn has committed its input and result together.
pub trait DiagnosticQueue<Domain: DiagnosticDomain> {
    type Input: Send;

    fn next(
        &mut self,
        controller_version: u32,
    ) -> impl std::future::Future<Output = Result<Option<Self::Input>>> + Send;

    /// False leaves the current input pending because a prerequisite or cancellation prevented the commit.
    fn process(&mut self, input: Box<Self::Input>) -> impl std::future::Future<Output = Result<bool>> + Send;
}
