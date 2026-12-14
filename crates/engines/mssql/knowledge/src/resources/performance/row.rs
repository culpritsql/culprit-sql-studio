//! One decoder preserves native Windows counter types for both standard and explicitly requested populations.
use super::*;
use crate::row::{NativeRow, invalid_data, optional_text, signed_integer, text};
use culprit_model::{MeasurementScope, ResetMarker, plan::digest};

pub enum CounterMeasurement {
    Value(NativeCounterSample),
    Rejected(CounterRatioGap),
}
pub struct CounterInput {
    object: String,
    name: String,
    instance: Option<String>,
    identity: Vec<u8>,
    key: String,
    native_type: i32,
    value: i64,
}
impl CounterInput {
    pub fn decode(row: &NativeRow) -> Result<Self> {
        let object = text(row, "native_object")?;
        let name = text(row, "native_name")?;
        let instance = optional_text(row, "native_instance")?.ok_or_else(invalid_data)?;
        let instance = (!instance.is_empty()).then_some(instance);
        let identity = serde_json::to_vec(&(&object, &name, &instance)).map_err(|_| invalid_data())?;
        Ok(Self {
            object,
            name,
            instance,
            key: digest(&identity),
            identity,
            native_type: crate::row::narrow::<i32>(signed_integer(row, "native_type")?)?,
            value: signed_integer(row, "value")?,
        })
    }
    pub fn object(&self) -> &str {
        &self.object
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn instance(&self) -> Option<&str> {
        self.instance.as_deref()
    }
    pub fn identity(&self) -> &[u8] {
        &self.identity
    }
    pub fn measurement(self, spec: &PerformanceCounterSpec, scope: MeasurementScope) -> Result<CounterMeasurement> {
        let Some(value) = culprit_model::Counter::from_i64(self.value) else {
            if spec.ratio.is_none() {
                return Err(invalid_data());
            }
            return Ok(CounterMeasurement::Rejected(CounterRatioGap {
                key: self.key,
                raw_value: self.value.to_string(),
                native_object: self.object,
                native_name: self.name,
                native_instance: self.instance,
                native_type: self.native_type.to_string(),
            }));
        };
        let (nature, unit) = spec.meaning(self.native_type);
        let sample = NativeCounterSample {
            key: self.key,
            value: MeasurementValue::Integer(value),
            unit,
            nature,
            scope,
            reset: ResetMarker::Unknown,
            native_object: self.object,
            native_name: self.name,
            native_instance: self.instance,
            native_type: Some(self.native_type.to_string()),
        };
        if !sample.is_valid() {
            return Err(invalid_data());
        }
        Ok(CounterMeasurement::Value(sample))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::Val;

    #[test]
    fn native_counter_type_and_instance_survive_exact_decode() {
        let field = PROFILE.fields.iter().find(|field| field.id == "log_bytes_flushed").unwrap();
        let decode = |kind, value| {
            let row = NativeRow::new([
                ("native_object", Val::Text("Native:Databases".into())),
                ("native_name", Val::Text(field.native_name.into())),
                ("native_instance", Val::Text("Measured".into())),
                ("native_type", Val::Int(kind)),
                ("value", Val::Int(value)),
            ]);
            CounterInput::decode(&row).unwrap().measurement(field, MeasurementScope::Database)
        };
        let CounterMeasurement::Value(positive) = decode(272_696_320, 9_007_199_254_740_993).unwrap() else {
            panic!("a supported native bigint must stay measurable");
        };
        assert_eq!(positive.value.integer(), Some(9_007_199_254_740_993));
        assert_eq!(positive.native_instance.as_deref(), Some("Measured"));
        assert_eq!(positive.nature, CounterNature::Cumulative);
        let CounterMeasurement::Value(unsupported) = decode(65_792, 0).unwrap() else {
            panic!("an unsupported native type still supplies an original");
        };
        assert_eq!(unsupported.value.integer(), Some(0));
        assert_eq!(unsupported.nature, CounterNature::Unknown);
        assert!(decode(272_696_320, -1).is_err());
    }
}
