//! Finding identities shared by native diagnoses and the views that link to them.

use crate::{CheckId, FindingId};

use super::indexes::diagnosis::index_columns_subject_key;

pub(crate) const MISSING_INDEX: &str = "missing-index";
pub(crate) const TUNING_ADVICE: &str = "tuning-advice";
pub(crate) const TIER_LIMIT: &str = "tier-limit";
pub(crate) const LOG_WRITE_LIMIT: &str = "log-write";

pub(crate) fn missing_index_finding_id(table: &str, keys: &[String]) -> Option<FindingId> {
    let check = CheckId::parse(MISSING_INDEX).expect("declared check ID");
    FindingId::new(&check, &index_columns_subject_key(table, keys)).ok()
}

pub(crate) fn create_index_subject_key(table: &str, columns: &[String]) -> String {
    format!("create-index:{}", index_columns_subject_key(table, columns))
}

pub(crate) fn drop_index_subject_key(table: &str, index: &str) -> String {
    format!("drop-index:{table}.{index}")
}

pub(crate) fn tuning_create_index_finding_id(table: &str, columns: &[String]) -> Option<FindingId> {
    let check = CheckId::parse(TUNING_ADVICE).expect("declared check ID");
    FindingId::new(&check, &create_index_subject_key(table, columns)).ok()
}

pub(crate) fn tuning_drop_index_finding_id(table: &str, index: &str) -> Option<FindingId> {
    let check = CheckId::parse(TUNING_ADVICE).expect("declared check ID");
    FindingId::new(&check, &drop_index_subject_key(table, index)).ok()
}

pub(crate) fn log_write_tier_limit_finding_id() -> FindingId {
    let check = CheckId::parse(TIER_LIMIT).expect("declared check ID");
    FindingId::new(&check, LOG_WRITE_LIMIT).expect("declared tier-limit finding")
}
