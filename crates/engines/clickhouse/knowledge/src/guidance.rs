//! Wording for native evidence the HTTP source cannot provide.
use culprit_check_kit::index_remedy::{ExistingIndexAdvice, ExistingIndexChange};
use culprit_model::{catalog_key, i18n::CatalogKey};

pub const MISSING_WAIT_EVIDENCE: CatalogKey<'static> = catalog_key!("core.engines.clickhouse.waits");
const EXISTING_INDEX_ADVICE: CatalogKey<'static> = catalog_key!("core.engines.clickhouse.sort_key");
pub const CAPTURED_DDL: CatalogKey<'static> = catalog_key!("provider.clickhouse.ddl");

pub fn modify_existing_index(_change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
    ExistingIndexAdvice::Refused(culprit_model::i18n::t(EXISTING_INDEX_ADVICE, &[]))
}
