//! What failed in the collector's own work: the stages at which everything fails, and the pieces that rest or were given
//! up.
use super::readiness::{Reason, ReasonCode};
use super::*;
use crate::failing::{Failing, sentence, stages};
use culprit_protocol::FailedStage;

#[derive(Clone, Default)]
pub(super) struct FailedWork(Vec<FailedStage>);

impl FailedWork {
    /// Of all journals.
    pub fn new(lists: &[Failing], now_ms: i64) -> Self {
        Self(stages(lists, now_ms))
    }

    pub fn reasons(&self) -> impl Iterator<Item = Reason> {
        self.0.iter().filter_map(|failed| {
            let code = if failed.broken.is_some() { ReasonCode::WorkBroken } else { ReasonCode::WorkFailing };
            Some(Reason::new(code, sentence(failed)?))
        })
    }

    /// Every stage, so that a zero is a statement and not a gap.
    pub fn write_metrics(&self, body: &mut impl std::io::Write) -> Result<()> {
        for FailedStage { stage, broken, resting, given_up, .. } in &self.0 {
            for (name, value) in [
                ("broken", u64::from(broken.is_some())),
                ("resting", u64::from(*resting)),
                ("given_up_total", *given_up),
            ] {
                writeln!(body, "culprit_collector_work_{name}{{stage=\"{stage}\"}} {value}")
                    .map_err(|_| locate_error!(metric_error()))?;
            }
        }
        Ok(())
    }
}
