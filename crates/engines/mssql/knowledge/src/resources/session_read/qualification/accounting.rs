//! Recorded SQL Server qualification, bound to the host's native receipt at assembly.
//! The live reader and replay use the same counters, source window and phase budgets.

use super::{
    AccountingView, Phase, PhaseView, Qualification, SourceReadMetrics, covers_source_window, valid_phase_accounting,
    valid_qualification_accounting,
};
use crate::resources::session_read::{MssqlSessionReadWork, NativeReadSettlement};
use culprit_protocol::{
    CollectionBudget,
    read_metrics::{NativeWork, ReadWorkMetrics},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub type RecordedSessionWork = MssqlSessionReadWork<MssqlQualificationReadWork>;

/// The host's work union selects the SQL Server session proof it carries.
pub trait SessionBinding: NativeWork + Sized + From<RecordedSessionWork> {
    fn as_mssql(&self) -> Option<&RecordedSessionWork>;
}

/// A qualification phase can only hold SQL Server's own session work.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct PhaseSessionWork {
    pub session: Box<RecordedSessionWork>,
}

impl From<RecordedSessionWork> for PhaseSessionWork {
    fn from(session: RecordedSessionWork) -> Self {
        Self { session: Box::new(session) }
    }
}

impl SessionBinding for PhaseSessionWork {
    fn as_mssql(&self) -> Option<&RecordedSessionWork> {
        Some(&self.session)
    }
}

impl NativeWork for PhaseSessionWork {
    type Source = ();
    type Summary = crate::resources::session_read::NativeSessionReadSummary;

    fn is_unobserved_after_failed_acquisition(&self) -> bool {
        self.is_valid() && self.session.has_no_observation()
    }
    fn is_valid(&self) -> bool {
        self.session.is_valid(MssqlQualificationReadWork::is_valid)
            && serde_json::to_vec(self)
                .is_ok_and(|bytes| bytes.len() <= crate::resources::session_read::MAX_NATIVE_SESSION_WORK_BYTES)
    }
    fn is_settled(&self) -> bool {
        self.is_valid() && self.session.settlement == NativeReadSettlement::Quiescent
    }
    fn has_unconfirmed_work(&self) -> bool {
        self.session.has_unconfirmed_work()
    }
    fn summary(&self, _: Option<&()>) -> culprit_model::Result<Self::Summary> {
        Err(crate::row::invalid_data())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ReadPhaseAccounting {
    pub queries: u32,
    /// Original template hashes and counters. Preview availability grants no native authority.
    pub metrics: Box<ReadWorkMetrics<PhaseSessionWork>>,
    /// Actual connection SET batches, distinct from reader queries and unavailable native setup CPU/I/O.
    pub session_setup: Box<ReadWorkMetrics<PhaseSessionWork>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct MssqlQualificationReadWork {
    /// One parent allowance and absolute lifetime cover both connections and source work.
    pub aggregate_budget: CollectionBudget,
    pub preparation: ReadPhaseAccounting,
    pub observer: ReadPhaseAccounting,
}

impl<Native: SessionBinding> From<SourceReadMetrics> for ReadWorkMetrics<Native> {
    fn from(metrics: SourceReadMetrics) -> Self {
        Self {
            native_session_work: metrics
                .session
                .map(|session| Box::new(Native::from(session.map_qualification(MssqlQualificationReadWork::from)))),
            ..metrics.client.into()
        }
    }
}

impl From<Qualification> for MssqlQualificationReadWork {
    fn from(proof: Qualification) -> Self {
        Self {
            aggregate_budget: proof.aggregate_budget,
            preparation: proof.preparation.into(),
            observer: proof.observer.into(),
        }
    }
}

impl From<Phase> for ReadPhaseAccounting {
    fn from(phase: Phase) -> Self {
        Self {
            queries: phase.queries,
            metrics: Box::new(ReadWorkMetrics {
                native_session_work: phase
                    .session
                    .map(|session| Box::new(PhaseSessionWork::from(session.into_unqualified()))),
                ..phase.client.into()
            }),
            session_setup: Box::new(phase.session_setup.into()),
        }
    }
}

impl ReadPhaseAccounting {
    pub fn is_valid(&self) -> bool {
        // Check the shape before recursing through a session. A paid phase cannot itself buy another phase.
        if self.session_setup.native_session_work.is_some()
            || self
                .metrics
                .native_session_work
                .as_deref()
                .is_some_and(|session| session.as_mssql().is_none_or(|work| work.qualification_work.is_some()))
        {
            return false;
        }
        valid_phase_accounting(
            self.queries,
            self.metrics.is_valid(),
            self.session_setup.is_valid(),
            self.metrics.task_count(),
        )
    }

    fn view(&self) -> PhaseView<'_> {
        PhaseView {
            queries: self.queries,
            valid: self.is_valid(),
            metrics: AccountingView::recorded(&self.metrics),
            setup: AccountingView::recorded(&self.session_setup),
        }
    }

    fn settled(&self) -> bool {
        AccountingView::recorded(&self.metrics).settled && AccountingView::recorded(&self.session_setup).settled
    }
}

impl MssqlQualificationReadWork {
    pub fn is_valid(&self) -> bool {
        valid_qualification_accounting(&self.aggregate_budget, self.preparation.is_valid(), self.observer.is_valid())
    }

    /// Numerical-window admission only. This supplies neither grant nor active-cancellation certification.
    pub fn covers_source<Native: SessionBinding>(&self, source: &ReadWorkMetrics<Native>, queries: u32) -> bool {
        if !self.is_valid() {
            return false;
        }
        covers_source_window(
            &self.aggregate_budget,
            true,
            &self.preparation.view(),
            &self.observer.view(),
            &AccountingView::recorded(source),
            queries,
        )
    }

    fn phases_settled(&self) -> bool {
        self.is_valid()
            && self.preparation.settled()
            && self.observer.settled()
            && self
                .observer
                .metrics
                .native_session_work
                .as_deref()
                .and_then(SessionBinding::as_mssql)
                .is_some_and(|work| work.settlement == NativeReadSettlement::Quiescent)
    }
}

impl<'a> AccountingView<'a> {
    fn recorded<Native: SessionBinding>(metrics: &'a ReadWorkMetrics<Native>) -> Self {
        Self::new(
            metrics.is_valid(),
            metrics.client_is_settled(),
            metrics.task_count(),
            metrics.charged_bytes(),
            metrics.native_session_work.as_deref().and_then(Native::as_mssql),
        )
    }
}

impl RecordedSessionWork {
    /// A valid source-bound measurement needs a final native sample. A change of member, role or
    /// clock cannot be repaired by the independent observer.
    pub fn measures_source(
        &self,
        source: crate::resources::session_read::SessionReadSource<'_>,
        source_window: Option<(&str, &str)>,
        database_writable: impl FnOnce() -> Option<bool>,
    ) -> bool {
        let Some(interval) = self.interval.as_deref() else { return false };
        if &interval.context.target != source.target || interval.latest.is_none() || !interval.has_comparable_counters()
        {
            return false;
        }
        let binding = self.owner_binding(Some(source), database_writable);
        self.state(binding) == crate::resources::session_read::NativeReadWorkState::Settled
            && self.qualification_work.as_deref().is_none_or(MssqlQualificationReadWork::phases_settled)
            && interval_overlaps_source_window(
                &interval.context.observed_from,
                &interval.context.observed_until,
                source_window,
            )
    }
}

fn interval_overlaps_source_window(
    interval_from: &str,
    interval_until: &str,
    source_window: Option<(&str, &str)>,
) -> bool {
    let Some((src_from, src_until)) = source_window else {
        return true;
    };
    let parse = |raw: &str| culprit_model::parse_utc_instant(raw).ok();
    match (parse(interval_from), parse(interval_until), parse(src_from), parse(src_until)) {
        (Some(int_from), Some(int_until), Some(src_from), Some(src_until)) => {
            int_from <= int_until && src_from <= src_until && int_from <= src_until && src_from <= int_until
        }
        _ => false,
    }
}
