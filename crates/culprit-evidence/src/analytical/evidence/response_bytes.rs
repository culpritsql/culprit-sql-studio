//! A decoded response is bounded without allocating a second JSON document.
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use serde::Serialize;
use std::io;
use std::io::Write;

pub(super) fn count(value: &impl Serialize, limit: usize) -> Result<usize> {
    measure(value, limit).map_err(|_| locate_error!(DeliveryProblem::Capacity.error()))
}

pub(super) enum MeasureError {
    LimitExceeded,
    Serialization,
}

pub(super) fn measure(value: &impl Serialize, limit: usize) -> std::result::Result<usize, MeasureError> {
    let mut counter = Counter { bytes: 0, limit, exceeded: false };
    serde_json::to_writer(&mut counter, value)
        .map_err(|_| if counter.exceeded { MeasureError::LimitExceeded } else { MeasureError::Serialization })?;
    Ok(counter.bytes)
}

struct Counter {
    bytes: usize,
    limit: usize,
    exceeded: bool,
}
impl Write for Counter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.bytes) {
            self.exceeded = true;
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        self.bytes += bytes.len();
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_byte_limits_remain_distinct_from_serialization_failures() {
        let value = serde_json::json!({ "value": "é\n" });
        let exact = serde_json::to_vec(&value).unwrap().len();
        assert!(matches!(measure(&value, exact), Ok(bytes) if bytes == exact));
        assert!(matches!(measure(&value, exact - 1), Err(MeasureError::LimitExceeded)));

        struct Invalid;
        impl Serialize for Invalid {
            fn serialize<S: serde::Serializer>(&self, _: S) -> std::result::Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("fixture cannot be encoded"))
            }
        }
        assert!(matches!(measure(&Invalid, exact), Err(MeasureError::Serialization)));
    }
}
