//! What only one engine recorded about waiting, beside the waits and the measurements that every engine shares.

use culprit_model::waits::ActivityHistory;
use serde_json::Value;

pub trait OwnWaits<Scan: ?Sized> {
    /// What the server itself recorded about its sessions, sample by sample.
    fn activity(scan: &Scan) -> Option<&ActivityHistory>;
    fn beside(scan: &Scan) -> BesideWaits;
}

/// For a person the finished lines, for a program the same under the names of the answer.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BesideWaits {
    /// Why the server's own record of its sessions is missing.
    pub activity_unavailable: Option<String>,
    /// How its statements ended. It stands right after the waits.
    pub endings: String,
    /// What its machines had left. It stands with the other measurements.
    pub machines: String,
    pub fields: Vec<(&'static str, Value)>,
}

/// The answers of one engine, for a report that doesn't know the type of its facts.
pub struct WaitAnswers<Scan: ?Sized> {
    pub activity: for<'a> fn(&'a Scan) -> Option<&'a ActivityHistory>,
    pub beside: fn(&Scan) -> BesideWaits,
}

impl<Scan: ?Sized> WaitAnswers<Scan> {
    pub fn of<Own: OwnWaits<Scan>>() -> Self {
        Self { activity: Own::activity, beside: Own::beside }
    }
}
