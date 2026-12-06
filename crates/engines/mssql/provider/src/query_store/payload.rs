//! Raw native payloads are private and never serialized. Consumers explicitly choose display or redacted export.
use crate::{
    read::{invalid_data, optional_boolean},
    value::Rec,
};
use culprit_model::Result;
use culprit_model::plan::PayloadUnavailable;

const ENCRYPTION: (&str, PayloadUnavailable) = ("encrypted", PayloadUnavailable::Encrypted);
const QUERY_STORE_PROTECTION: &[(&str, PayloadUnavailable)] =
    &[ENCRYPTION, ("restricted", PayloadUnavailable::Restricted)];
#[derive(Clone)]
pub(crate) enum Payload {
    Text(String),
    Unavailable(PayloadUnavailable),
}
impl Payload {
    pub(crate) fn read(row: &Rec, bytes: Option<usize>, limit: usize) -> Result<Self> {
        Self::read_column(row, "payload", bytes, limit, Self::protection_problem(row, QUERY_STORE_PROTECTION)?)
    }
    pub(crate) fn read_cached(row: &Rec, column: &str, bytes: Option<usize>, limit: usize) -> Result<Self> {
        Self::read_column(row, column, bytes, limit, Self::cached_protection_problem(row)?)
    }
    pub(crate) fn cached_protection_problem(row: &Rec) -> Result<Option<PayloadUnavailable>> {
        Self::protection_problem(row, &[ENCRYPTION])
    }
    fn protection_problem(row: &Rec, protection: &[(&str, PayloadUnavailable)]) -> Result<Option<PayloadUnavailable>> {
        let mut unknown = false;
        for &(flag, reason) in protection {
            match optional_boolean(row, flag)? {
                Some(true) => return Ok(Some(reason)),
                Some(false) => {}
                None => unknown = true,
            }
        }
        Ok(unknown.then_some(PayloadUnavailable::SourceUnavailable))
    }
    fn read_column(
        row: &Rec,
        column: &str,
        bytes: Option<usize>,
        limit: usize,
        protection_problem: Option<PayloadUnavailable>,
    ) -> Result<Self> {
        if let Some(reason) = protection_problem {
            return Ok(Self::Unavailable(reason));
        }
        if bytes.is_some_and(|bytes| bytes > limit) {
            return Ok(Self::Unavailable(PayloadUnavailable::Oversized));
        }
        let Some(raw) = row.str(column).filter(|value| !value.is_empty()) else {
            return Ok(Self::Unavailable(PayloadUnavailable::Missing));
        };
        if bytes != Some(raw.encode_utf16().count() * 2) {
            return Err(invalid_data());
        }
        Ok(Self::Text(raw))
    }
    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            Self::Unavailable(_) => None,
        }
    }
}
