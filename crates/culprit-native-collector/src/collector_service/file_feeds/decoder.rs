//! The log formats that a configuration can name. Which ones exist, and how their records read, is the engines' answer.

use culprit_core::{
    source_id::NATIVE_FAILURES,
    supplied_logs::{FollowedLog, PageRecords},
};
use culprit_model::{EngineId, Result};
use culprit_protocol::own_logs::LogPage;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::{borrow::Cow, fmt};

#[derive(Clone, Copy)]
pub struct Decoder(FollowedLog);

/// How a configuration and an inventory write it. The ID of a feed is a checksum of this form.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Names<'a> {
    engine: Cow<'a, EngineId>,
    format: Cow<'a, str>,
}

impl Decoder {
    pub fn named(engine: &EngineId, format: &str) -> Option<Self> {
        FollowedLog::all().find(|log| log.engine() == engine && log.format() == format).map(Self)
    }

    pub(super) fn engine(self) -> &'static EngineId {
        self.0.engine()
    }

    pub(super) fn read(self, page: &LogPage<'_>) -> Result<PageRecords> {
        self.0.read(page, NATIVE_FAILURES)
    }

    fn names(self) -> Names<'static> {
        Names { engine: Cow::Borrowed(self.0.engine()), format: self.0.format().into() }
    }
}

impl PartialEq for Decoder {
    fn eq(&self, other: &Self) -> bool {
        (self.engine(), self.0.format()) == (other.engine(), other.0.format())
    }
}

impl Eq for Decoder {}

impl fmt::Debug for Decoder {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{} {}", self.engine(), self.0.format())
    }
}

impl Serialize for Decoder {
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        self.names().serialize(out)
    }
}

impl<'de> Deserialize<'de> for Decoder {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let Names { engine, format } = Names::deserialize(input)?;
        Self::named(&engine, &format).ok_or_else(|| de::Error::custom("no engine can follow a log of this format"))
    }
}
