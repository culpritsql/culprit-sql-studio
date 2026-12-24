pub(super) use culprit_model::plan::digest;
pub(super) use culprit_model::time::{canonical_time, valid_local_time};

pub(super) fn unsigned_decimal(value: &str) -> bool {
    value.len() <= 20 && value.parse::<u64>().is_ok_and(|number| number.to_string() == value)
}
