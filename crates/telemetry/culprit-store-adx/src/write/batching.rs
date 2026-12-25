use culprit_model::{Result, error_detail::DeliveryProblem, locate_error};

/// ADX refuses a table policy outside these bounds.
const SHORTEST_SECONDS: u32 = 10;
const LONGEST_SECONDS: u32 = 30 * 60;
const DEFAULT_SECONDS: u32 = 5 * 60;
const MINUTE_SECONDS: u32 = 60;
/// What ADX needs after the window to make a small batch visible.
const INGESTION_SECONDS: u32 = 10;

/// How long the tables' batching policy lets ADX hold accepted rows back. The operator sets the policy in ADX. Told
/// about it here, delivery looks for the rows when they can be there and sends nothing again while they can still
/// be on their way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchingWindow {
    seconds: u32,
}
impl Default for BatchingWindow {
    fn default() -> Self {
        Self { seconds: DEFAULT_SECONDS }
    }
}
impl BatchingWindow {
    pub fn from_seconds(seconds: u32) -> Result<Self> {
        if !(SHORTEST_SECONDS..=LONGEST_SECONDS).contains(&seconds) {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error(), "delivery.adx.batching_window"));
        }
        Ok(Self { seconds })
    }
    /// A batch can fill up long before its window ends, so a long window is still checked every minute.
    pub(super) fn check_ms(self) -> u32 {
        self.seconds.min(MINUTE_SECONDS) * 1000
    }
    /// When rows are there that had to wait for the whole window. The rows of a table that is written all the time
    /// join a window that has already begun, and come sooner.
    pub(super) fn expected_ms(self) -> u32 {
        (self.seconds + INGESTION_SECONDS) * 1000
    }
    /// A minute more than the window. A short window doesn't make a slow ingestion a lost one.
    pub(super) fn timeout_ms(self) -> u32 {
        (self.seconds.max(DEFAULT_SECONDS) + MINUTE_SECONDS) * 1000
    }
}

#[cfg(test)]
mod tests {
    use super::BatchingWindow;

    #[test]
    fn a_shorter_window_is_checked_sooner_and_never_sends_again_sooner() {
        let times = |window: BatchingWindow| (window.check_ms(), window.expected_ms(), window.timeout_ms());
        let of = |seconds| times(BatchingWindow::from_seconds(seconds).unwrap());
        assert_eq!(times(BatchingWindow::default()), (60_000, 310_000, 360_000));
        assert_eq!([of(10), of(30)], [(10_000, 20_000, 360_000), (30_000, 40_000, 360_000)]);
        assert_eq!([of(600), of(1_800)], [(60_000, 610_000, 660_000), (60_000, 1_810_000, 1_860_000)]);
    }

    #[test]
    fn a_window_that_adx_would_refuse_is_refused() {
        assert!(BatchingWindow::from_seconds(9).is_err());
        assert!(BatchingWindow::from_seconds(1_801).is_err());
    }
}
