//! The compile history that was read after a compile wait. No query is selected, because the waiting one has no plan yet.
use crate::telemetry::{
    SourceReadFocus, SourceReadPrerequisite,
    source_read::{answer::response::SourceReadResponse, invalid},
};
use culprit_model::error::Result;
use culprit_mssql::{
    query_store::compilation::MssqlQueryCompilation, source_read::recent_compilations::RecentCompilationsAnswer,
};
use culprit_protocol::DiagnosticEvidenceRef;

impl SourceReadFocus {
    pub(super) fn follows_compile_wait(&self) -> bool {
        matches!(&self.prerequisite, SourceReadPrerequisite::Mssql(proof) if proof.compilation_admission().is_some())
    }
}

impl<'a> SourceReadResponse<'a> {
    pub(super) fn recent_compilations(self) -> Result<RecentCompilationsAnswer> {
        let rows = self.recorded_compilations().collect::<Vec<_>>();
        RecentCompilationsAnswer::from_compilations(self.receipts, rows)
    }

    pub(super) fn recorded_compilations(
        &self,
    ) -> impl Iterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a MssqlQueryCompilation)>> + '_ {
        self.points().map(|row| {
            let (reference, point) = row?;
            let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlQueryCompilation(compilation),
            )) = &point.body
            else {
                return Err(culprit_model::locate_error!(invalid()));
            };
            Ok((reference, compilation.as_ref()))
        })
    }
}
