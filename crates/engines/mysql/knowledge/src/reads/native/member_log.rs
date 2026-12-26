//! Read what the server logged about one member of its group.
use crate::{
    member_log::{MAX_MEMBER_LOG_ENTRIES, MemberLogEntry, MemberLogRequest, query},
    reads::session::{QueryRead, Value},
};
use culprit_model::Result;
use culprit_protocol::CollectionStop;

pub struct MemberLogEntries {
    /// The newest first.
    pub entries: Vec<MemberLogEntry>,
    pub complete: bool,
}

pub async fn read(reader: &mut impl QueryRead, asked: &MemberLogRequest, limit: usize) -> Result<MemberLogEntries> {
    if limit == 0 || limit > MAX_MEMBER_LOG_ENTRIES {
        return Err(CollectionStop::RowLimit.error());
    }
    let [from, until] = asked.microseconds()?.map(Value::UInt);
    let parameters = vec![from, until, asked.address.as_str().into(), Value::UInt(limit as u64 + 1)];
    let mut rows = reader.read(&query(), parameters, limit + 1).await?;
    let complete = rows.len() <= limit;
    rows.truncate(limit);
    let entries = rows.iter().filter_map(|row| asked.decode(row).transpose()).collect::<Result<_>>()?;
    Ok(MemberLogEntries { entries, complete })
}

#[cfg(test)]
mod tests;
