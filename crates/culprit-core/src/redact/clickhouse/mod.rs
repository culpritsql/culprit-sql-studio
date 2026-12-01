//! ClickHouse snapshot observation sharing redaction.

use super::{FactShareDisposition, opaque};
use crate::facts::ClickhouseFact;

pub(crate) fn withdraw_for_sharing(fact: &mut ClickhouseFact) -> FactShareDisposition {
    if let ClickhouseFact::Observation(point) = fact {
        point.redact_for_sharing(opaque);
    }
    FactShareDisposition::Keep
}
