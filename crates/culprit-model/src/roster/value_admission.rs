//! Admit engine ownership carried by Rust fields and explicitly classified native formats.
use std::fmt;

use crate::engine_owners::OwnerClaims;

use super::{EngineRefusal, Roster};
use crate::{EngineId, EngineOwners, OwnerVisitor, OwnerWalkError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueAdmissionError {
    Refused(EngineRefusal),
    InvalidValue,
    DepthLimit,
}

impl fmt::Display for ValueAdmissionError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => write!(out, "{refusal:?}"),
            Self::InvalidValue => out.write_str("missing or incompatible native owner context"),
            Self::DepthLimit => out.write_str("engine admission depth limit exceeded"),
        }
    }
}

impl std::error::Error for ValueAdmissionError {}

impl From<ValueAdmissionError> for EngineRefusal {
    fn from(error: ValueAdmissionError) -> Self {
        match error {
            ValueAdmissionError::Refused(refusal) => refusal,
            ValueAdmissionError::InvalidValue => Self::InvalidSource,
            ValueAdmissionError::DepthLimit => Self::DepthLimit,
        }
    }
}

impl From<ValueAdmissionError> for crate::Error {
    fn from(error: ValueAdmissionError) -> Self {
        EngineRefusal::from(error).into()
    }
}

pub(super) fn admit<T: EngineOwners<EngineId> + ?Sized>(roster: &Roster, value: &T) -> Result<(), ValueAdmissionError> {
    admit_claims(collect_claims(value)?, |id| roster.resolve(id).map(|_| ()))
}

pub fn collect_claims(
    value: &(impl EngineOwners<EngineId> + ?Sized),
) -> Result<OwnerClaims<EngineId>, ValueAdmissionError> {
    OwnerVisitor::collect(value).map_err(|error| match error {
        OwnerWalkError::Refused | OwnerWalkError::InvalidContext | OwnerWalkError::ClaimLimit => {
            ValueAdmissionError::InvalidValue
        }
        OwnerWalkError::DepthLimit => ValueAdmissionError::DepthLimit,
    })
}

pub fn admit_claims(
    claims: OwnerClaims<EngineId>,
    mut require: impl FnMut(&EngineId) -> super::ResolveResult<()>,
) -> Result<(), ValueAdmissionError> {
    claims.admit(|id| require(id).map_err(ValueAdmissionError::Refused), || ValueAdmissionError::InvalidValue)
}
