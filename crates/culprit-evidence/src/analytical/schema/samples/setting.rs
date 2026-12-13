//! Both directions preserve configured, effective and secondary values as independent columns.
use super::Setting;
use crate::analytical::schema::cell;
use culprit_model::Result;
use culprit_protocol::settings::SettingObservation;
use serde_json::{Map, Value};

impl Setting {
    pub fn from_observation(row: &SettingObservation) -> Result<Self> {
        Ok(Self {
            native_source: cell(&row.source)?,
            setting_namespace: cell(&row.namespace)?,
            setting_name: cell(&row.name)?,
            measurement_scope: cell(&row.scope)?,
            setting_nature: cell(&row.nature)?,
            configured_value: cell(&row.value)?,
            active_value: cell(&row.value_in_use)?,
            secondary_value: cell(&row.value_for_secondary)?,
            native_unit: cell(&row.unit)?,
            native_context: cell(&row.native_context)?,
            native_value_source: cell(&row.native_source)?,
            pending_restart: cell(&row.pending_restart)?,
            native_is_default: cell(&row.native_is_default)?,
            default_value: cell(&row.default_value)?,
            default_source: cell(&row.default_source)?,
        })
    }

    pub fn decode(values: &Map<String, Value>) -> Result<SettingObservation> {
        let row = Self::read(values);
        Ok(SettingObservation {
            source: row.native_source.text()?.into(),
            namespace: row.setting_namespace.text()?.into(),
            name: row.setting_name.text()?.into(),
            scope: row.measurement_scope.decode_text()?,
            nature: row.setting_nature.decode_text()?,
            value: row.configured_value.optional_text()?.map(str::to_owned),
            value_in_use: row.active_value.optional_text()?.map(str::to_owned),
            value_for_secondary: row.secondary_value.optional_text()?.map(str::to_owned),
            unit: row.native_unit.optional_text()?.map(str::to_owned),
            native_context: row.native_context.optional_text()?.map(str::to_owned),
            native_source: row.native_value_source.optional_text()?.map(str::to_owned),
            pending_restart: row.pending_restart.decode()?,
            native_is_default: row.native_is_default.decode()?,
            default_value: row.default_value.optional_text()?.map(str::to_owned),
            default_source: row.default_source.decode_text()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analytical::schema::ProjectedRow;
    use culprit_model::MeasurementScope;
    use culprit_protocol::settings::{SettingDefaultSource, SettingNature};

    #[test]
    fn configuration_round_trip_keeps_default_provenance_and_the_independent_effective_value() {
        let original = SettingObservation {
            source: "settings".into(),
            namespace: "catalog".into(),
            name: "worker_limit".into(),
            scope: MeasurementScope::Database,
            nature: SettingNature::Configuration,
            value: Some("0".into()),
            value_in_use: Some("4".into()),
            value_for_secondary: None,
            unit: None,
            native_context: Some("restart".into()),
            native_source: Some("default".into()),
            pending_restart: Some(true),
            native_is_default: Some(true),
            default_value: Some("0".into()),
            default_source: SettingDefaultSource::NativeFlag,
        };
        assert!(original.is_valid());
        let mut output = ProjectedRow::default();
        Setting::from_observation(&original).unwrap().append_to(&mut output).unwrap();
        let mut values = cell(&output).unwrap();
        let fields = values.as_object_mut().unwrap();
        assert_eq!(Setting::decode(fields).unwrap(), original);
        assert_eq!(fields.remove("SecondaryValue"), Some(Value::Null));
        assert!(Setting::decode(fields).is_err());
    }
}
