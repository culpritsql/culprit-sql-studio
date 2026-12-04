use super::{PostgresSettingsRead, Snapshot};

impl PostgresSettingsRead {
    pub(super) fn install_retained_settings(self: Box<Self>, snapshot: &mut Snapshot) {
        crate::facts::postgres::set_settings_read(snapshot, Some(self));
    }
}
