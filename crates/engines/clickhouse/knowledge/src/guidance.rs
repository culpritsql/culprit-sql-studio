//! Wording for native evidence the HTTP source cannot provide.
use culprit_model::{catalog_key, i18n::CatalogKey};

pub const MISSING_WAIT_EVIDENCE: CatalogKey<'static> = catalog_key!("core.engines.clickhouse.waits");
pub const EXISTING_INDEX_ADVICE: CatalogKey<'static> = catalog_key!("core.engines.clickhouse.sort_key");
pub const CAPTURED_DDL: CatalogKey<'static> = catalog_key!("provider.clickhouse.ddl");
