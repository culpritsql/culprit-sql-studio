//! What the reads that only a schedule makes leave to the next ones. The polls remember what they saw by themselves.
use super::FailedWork;
use crate::blocking::RecordedCrowd;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "seen", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum Recorded {
    /// Many waited for the same.
    Crowd(RecordedCrowd),
    /// Some work failed.
    FailedWork(Box<FailedWork>),
}

impl Recorded {
    pub fn crowd(&self) -> Option<&RecordedCrowd> {
        match self {
            Self::Crowd(crowd) => Some(crowd),
            Self::FailedWork(_) => None,
        }
    }

    fn failed_work(&self) -> Option<&FailedWork> {
        match self {
            Self::FailedWork(work) => Some(work),
            Self::Crowd(_) => None,
        }
    }

    pub(crate) fn are_valid(all: &[Self]) -> bool {
        RecordedCrowd::are_valid(all.iter().filter_map(Self::crowd))
            && FailedWork::are_valid(all.iter().filter_map(Self::failed_work))
    }

    pub(super) fn parted(all: Vec<Self>) -> (Vec<RecordedCrowd>, Vec<FailedWork>) {
        let (mut crowds, mut failed) = (Vec::new(), Vec::new());
        for one in all {
            match one {
                Self::Crowd(crowd) => crowds.push(crowd),
                Self::FailedWork(work) => failed.push(*work),
            }
        }
        (crowds, failed)
    }

    pub(super) fn joined(crowds: Vec<RecordedCrowd>, failed: Vec<FailedWork>) -> Vec<Self> {
        let failed = failed.into_iter().map(|work| Self::FailedWork(Box::new(work)));
        crowds.into_iter().map(Self::Crowd).chain(failed).collect()
    }
}
