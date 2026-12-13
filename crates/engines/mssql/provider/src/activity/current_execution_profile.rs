use super::{ActivityReader, IdentityDetail};
use culprit_model::Result;
use culprit_model::identity::FocusedRequestMembership;
use culprit_mssql_knowledge::request_work::execution_profile::{
    MssqlExecutionOperators, MssqlExecutionProfiles, MssqlExecutionProfilesUnavailable, NativeExecutionFocus,
    NativeExecutionPoint,
};
use culprit_protocol::CollectionStop;

#[cfg(test)]
pub(crate) mod tests;
