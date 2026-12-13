//! Bind the owner's configuration reading to the common Settings envelope.
use super::NativeSettingsFormat;
use culprit_mysql_knowledge::reads::Flavor;

impl From<Flavor> for NativeSettingsFormat {
    fn from(flavor: Flavor) -> Self {
        match flavor {
            Flavor::Mysql => Self::MysqlGlobalVariables,
            Flavor::Mariadb => Self::MariaDbGlobalVariables,
        }
    }
}

impl NativeSettingsFormat {
    pub(crate) fn mysql_flavor(self) -> Option<Flavor> {
        match self {
            Self::MysqlGlobalVariables => Some(Flavor::Mysql),
            Self::MariaDbGlobalVariables => Some(Flavor::Mariadb),
            Self::PostgresSettings | Self::MssqlSettings | Self::AzureSqlManagedInstanceSettings => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::NativeSettingsFormat;
    #[test]
    fn unrelated_settings_cannot_select_a_mysql_flavor() {
        assert!(NativeSettingsFormat::PostgresSettings.mysql_flavor().is_none());
    }
}
