//! One shared current-execution acquisition can answer parallel-worker questions and later TVP interpretation.
//! It never turns a newly observed cache into the historical victim's plan or claims complete profiling.
use super::{CurrentExecutionPrerequisite, MssqlPrerequisite};
use crate::facts::MssqlFact;
use crate::telemetry::source_read::{VerifiedRead, invalid};
use crate::telemetry::{SourceReadFocus, SourceReadPrerequisite, SourceReadQuestion};
use culprit_model::error::Result;
use culprit_mssql::source_read::execution_profile::CurrentExecutionProfileAnswer;

pub(super) fn current_execution_profile(
    read: VerifiedRead<'_>,
    proof: &MssqlPrerequisite,
) -> Result<CurrentExecutionProfileAnswer> {
    let proof = proof.execution().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    let (reference, point) =
        read.single_fact(
            |fact| {
                if let MssqlFact::MssqlCurrentExecutionProfile(point) = fact { Some(point) } else { None }
            },
        )?;
    CurrentExecutionProfileAnswer::from_point(read.receipts, proof, reference, point)
}

impl SourceReadFocus {
    pub fn execution_prerequisite(&self) -> Option<&CurrentExecutionPrerequisite> {
        let SourceReadPrerequisite::Mssql(proof) = &self.prerequisite else { return None };
        proof.execution().filter(|_| self.question == SourceReadQuestion::Mssql(proof.question()))
    }
}
