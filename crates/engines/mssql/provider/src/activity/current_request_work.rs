pub(crate) use culprit_mssql_knowledge::activity::reads::held::current_request_work::*;

use super::ActivityReader;
use crate::local_source::Context;
use crate::read::{Parameter, ReadError};
use crate::value::Rec;
use culprit_model::identity::{FocusedRequestBinding, FocusedRequestMembership};
use culprit_model::{ActivityKey, NativeIdentity, Result};
use culprit_mssql_knowledge::request_work::original::{
    MssqlCurrentRequestPlan, MssqlCurrentRequestWork, MssqlCurrentRequestWorkObservation, NativeCurrentWorkRead,
};
use culprit_protocol::request_work::RequestOrigin;
use culprit_protocol::{CollectionBudget, CollectionStop};

#[cfg(test)]
pub(crate) mod tests;
