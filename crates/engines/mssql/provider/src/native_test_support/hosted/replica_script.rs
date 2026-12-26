//! What a server answers to one whole replication read. The first and the last statements ask who answers.
use super::scripted::{ScriptError, cache, database_context, instance_epoch, metadata_of, replace};
pub use culprit_mssql_knowledge::replication::reads::fixture::{availability, geo, layout, primary, unavailable};
use culprit_mssql_knowledge::row::{NativeRow, Val};

pub type Reply = std::result::Result<Vec<NativeRow>, ScriptError>;

pub const BEFORE: &str = "2020-01-01T06:01:58Z";
pub const AFTER: &str = "2020-01-01T06:02:01Z";
pub const FINAL: &str = "2020-01-01T06:02:02Z";
/// The replica that answers.
pub const LOCAL: &str = "91487244-730d-4b83-8e49-d482241c7288";

pub fn authority(edition: i64, at: &str) -> Vec<Reply> {
    let platform = replace(&metadata_of(edition), &[("observed_at", Val::Text(at.into()))]);
    let database = replace(&database_context(edition), &[("observed_at", Val::Text(at.into()))]);
    let mut replies = vec![Ok(vec![platform])];
    if edition != 5 {
        replies.push(Ok(vec![instance_epoch(100)]));
    }
    replies.push(Ok(vec![database]));
    replies
}

pub fn recheck(edition: i64, at: &str) -> Vec<Reply> {
    let mut replies = authority(edition, at);
    if edition == 5 {
        let _ = replies.remove(0);
    }
    replies
}

pub fn pressure() -> NativeRow {
    replace(&cache::pressure(), &[("observed_at", Val::Text("2020-01-01T06:01:59Z".into()))])
}
