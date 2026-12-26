//! The settings of an elastic pool, which come from a source of their own.

use super::Mssql;
use crate::engines::NativeSettings;
use culprit_mssql::resources::pool::settings;

impl NativeSettings for Mssql {
    fn claims_source(&self, source: &str) -> bool {
        source == settings::MSSQL_POOL_SETTINGS_SOURCE
    }

    fn permits_source(&self, source: &str, subject: &culprit_protocol::CollectionSubject) -> bool {
        settings::permits_pool_source(source, subject)
    }

    fn accepts(
        &self,
        source: &crate::telemetry::CollectionDescription,
        row: &culprit_protocol::settings::SettingObservation,
    ) -> bool {
        settings::setting_fits_source(row, source)
    }
}
