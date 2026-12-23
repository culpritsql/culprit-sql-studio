//! Bind native pool scope observations to the owner's limitation wording.
use crate::telemetry::*;
use culprit_model::Result;

pub(super) fn limitations(source: &CollectionDescription) -> Result<Vec<culprit_model::i18n::Message>> {
    let Some(authority) = mssql_pool_current_authority(source)? else {
        return Ok(Vec::new());
    };
    let Some(native) = authority.native.as_deref() else {
        return Ok(Vec::new());
    };
    Ok(native.before.limitations())
}
