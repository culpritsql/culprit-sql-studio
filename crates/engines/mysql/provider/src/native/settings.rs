//! The existing allowlisted native SHOW query and its one checked scan/retained row projection.
use super::*;
use crate::{connect::Flavor, vars::VariableSet};
use culprit_mysql_knowledge::{operations::setting_names, settings::GlobalVariableReading};

pub(crate) fn names(flavor: Flavor) -> Result<Vec<&'static str>> {
    Ok(setting_names(flavor).collect())
}
pub(crate) fn query(flavor: Flavor) -> Result<String> {
    Ok(VariableSet::Configuration.query(&names(flavor)?))
}
pub(crate) fn decode(row: &Rec, flavor: Flavor) -> Result<GlobalVariableReading> {
    GlobalVariableReading::decode(flavor, row)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_native_decoder_preserves_global_nulls_units_and_compiled_default_provenance() {
        let row = Rec::from_values(vec![("variable_name", "SORT_BUFFER_SIZE".into()), ("value", "262144".into())]);
        let mysql = decode(&row, Flavor::Mysql).unwrap();
        let maria = decode(&row, Flavor::Mariadb).unwrap();
        assert_eq!(mysql.project().unwrap().default_value.as_deref(), Some("262144"));
        let (field, effective) = mysql.into_parts();
        assert_eq!(field.name, "sort_buffer_size");
        assert_eq!(field.unit, Some("B"));
        assert_eq!(effective.as_deref(), Some("262144"));
        assert_eq!(maria.project().unwrap().default_value.as_deref(), Some("2097152"));
        let missing =
            Rec::from_values(vec![("variable_name", "sort_buffer_size".into()), ("value", mysql_async::Value::NULL)]);
        let missing = decode(&missing, Flavor::Mysql).unwrap();
        assert!(missing.project().is_none());
        assert!(missing.into_parts().1.is_none());
    }
    #[test]
    fn existing_tagged_allowlist_shape_never_reads_credential_variables_or_repairs_foreign_rows() {
        let sql = query(Flavor::Mysql).unwrap();
        assert!(sql.starts_with("SHOW GLOBAL VARIABLES WHERE Variable_name IN ("));
        assert!(!sql.contains("password") && !sql.contains("init_connect"));
        let foreign = Rec::from_values(vec![("variable_name", "password".into()), ("value", "private".into())]);
        assert!(decode(&foreign, Flavor::Mysql).is_err());
    }

    #[test]
    fn native_and_retained_values_share_the_exact_size_limit() {
        let limit = culprit_model::catalog::MAX_NATIVE_SETTING_VALUE_BYTES;
        for (size, accepted) in [(limit, true), (limit + 1, false)] {
            let row = Rec::from_values(vec![
                ("variable_name", "sort_buffer_size".into()),
                ("value", "x".repeat(size).into()),
            ]);
            let reading = decode(&row, Flavor::Mysql);
            assert_eq!(reading.is_ok(), accepted);
            if let Ok(reading) = reading {
                let setting = reading.project();
                let retained =
                    culprit_core::telemetry::SettingObservation::from_mysql_global_variable(reading).unwrap();
                assert_eq!(retained.mysql_global_setting(Flavor::Mysql), setting);
            }
        }
    }
}
