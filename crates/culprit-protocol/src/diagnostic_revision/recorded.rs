//! What the reads that only a schedule makes leave to the next ones. The polls remember what they saw by themselves.
use super::{FailedWork, Seldom};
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
    /// It was in a log, but not often enough for an incident.
    Seldom(Box<Seldom>),
}

/// The same, each kind by itself.
#[derive(Default)]
pub(super) struct Parted {
    pub crowds: Vec<RecordedCrowd>,
    pub failed: Vec<FailedWork>,
    pub seldom: Vec<Seldom>,
}

impl Recorded {
    pub fn crowd(&self) -> Option<&RecordedCrowd> {
        match self {
            Self::Crowd(crowd) => Some(crowd),
            Self::FailedWork(_) | Self::Seldom(_) => None,
        }
    }

    fn failed_work(&self) -> Option<&FailedWork> {
        match self {
            Self::FailedWork(work) => Some(work),
            Self::Crowd(_) | Self::Seldom(_) => None,
        }
    }

    fn seldom(&self) -> Option<&Seldom> {
        match self {
            Self::Seldom(seldom) => Some(seldom),
            Self::Crowd(_) | Self::FailedWork(_) => None,
        }
    }

    pub(crate) fn are_valid(all: &[Self]) -> bool {
        RecordedCrowd::are_valid(all.iter().filter_map(Self::crowd))
            && FailedWork::are_valid(all.iter().filter_map(Self::failed_work))
            && Seldom::are_valid(all.iter().filter_map(Self::seldom))
    }

    pub(super) fn parted(all: Vec<Self>) -> Parted {
        let mut parted = Parted::default();
        for one in all {
            match one {
                Self::Crowd(crowd) => parted.crowds.push(crowd),
                Self::FailedWork(work) => parted.failed.push(*work),
                Self::Seldom(seldom) => parted.seldom.push(*seldom),
            }
        }
        parted
    }

    pub(super) fn joined(Parted { crowds, failed, seldom }: Parted) -> Vec<Self> {
        let failed = failed.into_iter().map(|work| Self::FailedWork(Box::new(work)));
        let seldom = seldom.into_iter().map(|seldom| Self::Seldom(Box::new(seldom)));
        crowds.into_iter().map(Self::Crowd).chain(failed).chain(seldom).collect()
    }
}
