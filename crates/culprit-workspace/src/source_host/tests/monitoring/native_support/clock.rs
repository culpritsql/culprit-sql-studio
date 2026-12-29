//! A collector beside a real server, whose own waiting takes no time.

use super::*;
use culprit_native_collector::collector::fleet::{FleetRunner, PlannedWait};
use culprit_protocol::FleetSummary;

/// The most that a test moves the clock on: two polls, and every rest between two reads.
const MOST_AHEAD: std::time::Duration = std::time::Duration::from_secs(180);

/// First, before there is a collector: its clock stays behind that of the server, however far a test then moves it on.
pub(in crate::source_host::tests::monitoring) fn stay_behind_the_server() {
    culprit_collector::clock::set_back(MOST_AHEAD);
}

/// Everything is read, and it's some minutes later. Whoever looks at it now is no longer behind the server.
pub(in crate::source_host::tests::monitoring) fn some_minutes_later() {
    culprit_collector::clock::set_back(std::time::Duration::ZERO);
}

/// Like `FleetRunner::run`. Whenever the collector says that it now waits, its clock moves on by exactly that time. So
/// each read comes after the same period and the same rest as in production, and only the server's clock stays behind.
///
/// Nothing of the collector is under way while it waits. A test that needs time to pass on the server has to wait for it.
pub(in crate::source_host::tests::monitoring) async fn run_without_waiting(
    runner: &mut FleetRunner<'_>,
    cancellation: &CancellationToken,
    most: u32,
    report: impl FnMut(&FleetCollectionEvent) -> Result<()>,
) -> Result<FleetSummary> {
    let (waits, mut planned) = tokio::sync::mpsc::unbounded_channel();
    let plan = |wait: PlannedWait<'_>| {
        if let PlannedWait::Turn(delay) = wait {
            waits.send(delay).expect("somebody moves the clock");
        }
        Ok(())
    };
    let run = Box::pin(runner.run_reporting(cancellation, Some(most), plan, |_| Ok(()), report));
    let clock = async {
        while let Some(delay) = planned.recv().await {
            tokio::time::pause();
            tokio::time::advance(delay).await;
            tokio::time::resume();
        }
    };
    tokio::select! {
        biased;
        summary = run => summary.map_err(Into::into),
        () = clock => unreachable!("the collector still runs"),
    }
}
