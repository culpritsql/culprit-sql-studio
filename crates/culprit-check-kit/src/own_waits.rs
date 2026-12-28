//! What only one engine recorded about waiting, beside the waits and the measurements that every engine shares.

use culprit_model::{Result, disclosure::SqlDisclosure, waits::ActivityHistory};
use serde_json::Value;

pub struct WaitReportContext<'a, Report = ()> {
    pub scan_id: &'a str,
    pub policy: SqlDisclosure,
    pub sections: &'a [Report],
}

pub trait OwnWaits<Scan: ?Sized, Report = ()> {
    const REEXPLAINED_REPORTS: &'static [&'static str] = &[];

    /// What the server itself recorded about its sessions, sample by sample.
    fn activity(scan: &Scan) -> Option<&ActivityHistory>;
    fn beside(scan: &Scan) -> BesideWaits;

    fn beside_reports(scan: &Scan, context: &WaitReportContext<'_, Report>) -> Result<Vec<(&'static str, Value)>> {
        let _ = (scan, context);
        Ok(Vec::new())
    }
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

pub type BesideWaitReports<Scan, Report = ()> =
    for<'a> fn(&Scan, &WaitReportContext<'a, Report>) -> Result<Vec<(&'static str, Value)>>;

/// The answers of one engine, for a report that doesn't know the type of its facts.
pub struct WaitAnswers<Scan: ?Sized, Report = ()> {
    pub reexplained_reports: &'static [&'static str],
    pub activity: for<'a> fn(&'a Scan) -> Option<&'a ActivityHistory>,
    pub beside: fn(&Scan) -> BesideWaits,
    pub beside_reports: BesideWaitReports<Scan, Report>,
}

impl<Scan: ?Sized, Report> WaitAnswers<Scan, Report> {
    pub fn of<Own: OwnWaits<Scan, Report>>() -> Self {
        Self {
            reexplained_reports: Own::REEXPLAINED_REPORTS,
            activity: Own::activity,
            beside: Own::beside,
            beside_reports: Own::beside_reports,
        }
    }
}
