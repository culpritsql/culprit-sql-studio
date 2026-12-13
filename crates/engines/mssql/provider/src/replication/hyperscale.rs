pub(crate) use culprit_mssql_knowledge::replication::reads::hyperscale::*;

use super::{CollectionStop, NativeRead, OwnedSample, Rec, Result, Selection, invalid_data, selection::Part};
use crate::local_source::Context;
use culprit_model::{Error, ErrorCode};
#[cfg(test)]
pub(crate) async fn read(
    reader: &mut impl NativeRead,
    owner: &Context,
    limit: usize,
) -> Result<(Part, Option<super::authority::Witness>)> {
    let scope = super::authority::scope(owner).ok();
    let (parts, witness) = super::authority::selected(reader, owner, scope.as_ref(), limit).await?;
    let first = parts.into_iter().next().ok_or_else(invalid_data)?;
    Ok((first, witness))
}

pub(crate) mod tests;
