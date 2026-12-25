//! What was read from the whole database after an incident: its log rate components, or what was compiled lately. No
//! query is selected after a compile wait, because the waiting one has no plan yet.
use crate::telemetry::{SourceReadFocus, SourceReadPrerequisite, source_read::answer::response::SourceReadResponse};
use crate::{ObservationBody, facts::native_fact};
use culprit_model::error::Result;
use culprit_mssql::{
    query_store::compilation::MssqlQueryCompilation, resources::hyperscale_log_components::HyperscaleLogComponent,
    source_read::log_rate::LogRateAnswer, source_read::recent_compilations::RecentCompilationsAnswer,
};

impl SourceReadFocus {
    pub(super) fn follows_compile_wait(&self) -> bool {
        matches!(&self.prerequisite, SourceReadPrerequisite::Mssql(proof) if proof.compilation_admission().is_some())
    }
}

pub(super) fn component(body: &ObservationBody) -> Option<&HyperscaleLogComponent> {
    native_fact!(body, Mssql(MssqlFact::HyperscaleLogComponent))
}

pub(super) fn compilation(body: &ObservationBody) -> Option<&MssqlQueryCompilation> {
    native_fact!(body, Mssql(MssqlFact::MssqlQueryCompilation))
}

impl SourceReadResponse<'_> {
    pub(super) fn log_rate(self) -> Result<LogRateAnswer> {
        let components = self.facts(component).collect::<Vec<_>>();
        LogRateAnswer::from_components(self.receipts, components)
    }

    pub(super) fn recent_compilations(self) -> Result<RecentCompilationsAnswer> {
        let queries = self.facts(compilation).collect::<Vec<_>>();
        RecentCompilationsAnswer::from_compilations(self.receipts, queries)
    }
}
