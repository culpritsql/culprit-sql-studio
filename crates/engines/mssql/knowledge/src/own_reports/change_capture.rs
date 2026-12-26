//! Both ways in which SQL Server passes changes on. Each has reports of its own, and both replay their saved reads alike.
use super::{count, replayed};
use crate::{
    facts::scan::{self, OwnScan, ReadIn},
    operations::{
        cdc::{self, CdcReport},
        change_feed::{self, ChangeFeedReport},
    },
};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::{Result, i18n::Message, message};
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;

type Reports<R> = Vec<std::result::Result<R, Refused>>;

pub fn cdc<Scan: OwnScan>(_: &ReportContext<'_>, scan: &Scan) -> Reports<CdcReport> {
    history(scan, MssqlChangeCaptureFamily::Cdc, cdc::explain_capture, cdc::unavailable)
}

pub fn change_feed<Scan: OwnScan>(_: &ReportContext<'_>, scan: &Scan) -> Reports<ChangeFeedReport> {
    history(scan, MssqlChangeCaptureFamily::ChangeFeed, change_feed::explain_capture, change_feed::unavailable)
}

fn history<Scan: OwnScan, R>(
    scan: &Scan,
    family: MssqlChangeCaptureFamily,
    explain: fn(&ReadIn<Scan>) -> Result<R>,
    unavailable: fn(&Message) -> R,
) -> Reports<R> {
    replayed::<Scan, _>(
        scan::change_capture_originals(scan, family),
        explain,
        unavailable,
        message!("view.change_capture.history.invalid"),
        |shown, total| message!("view.change_capture.history.limited", shown = count(shown), total = count(total)),
    )
}
