//! Shared native-field admission for closed SQL Server descriptor populations; no discovery or rate inference.
mod layout;
use crate::row::is_bigint;
use MssqlNativeFieldKind::{BooleanProperty, Identity, IntegerProperty, TextProperty};
use culprit_model::{
    Error, MeasurementScope, Result,
    native_counters::{CounterNature, CounterUnit, MeasurementValue, NativeCounterSet},
    time::ResetMarker,
};
use culprit_protocol::CollectionStop;
pub use layout::NativeFieldLayout;
use std::collections::BTreeSet;
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MssqlNativeFieldKind {
    Identity,
    IntegerProperty,
    TextProperty,
    BooleanProperty,
    Counter {
        unit: CounterUnit,
        nature: CounterNature,
    },
    /// Read-only native data whose collection prerequisite was not observed. Never a scalar measurement.
    UnqualifiedCounter {
        unit: CounterUnit,
        nature: CounterNature,
        required_global_trace_flag: u32,
    },
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MssqlNativeField {
    pub name: &'static str,
    pub kind: MssqlNativeFieldKind,
    pub required_column: bool,
    /// Documentation only: acquisition uses actual original catalog-column visibility, never version guessing.
    pub introduced_in: Option<u32>,
}
impl MssqlNativeField {
    pub const fn counter(name: &'static str, unit: CounterUnit, nature: CounterNature) -> Self {
        Self { name, kind: MssqlNativeFieldKind::Counter { unit, nature }, required_column: false, introduced_in: None }
    }
    pub const fn counter_since(name: &'static str, unit: CounterUnit, nature: CounterNature, major: u32) -> Self {
        Self { introduced_in: Some(major), ..Self::counter(name, unit, nature) }
    }
}
/// Original field absence is explicit; native NULL and an unavailable catalog column are different facts.
#[derive(Clone, Copy)]
pub enum MssqlNativeFieldValue<'a> {
    Observed(&'a str),
    Counter(u64),
    Unqualified { native_value: &'a str, required_global_trace_flag: u32 },
    NativeNull,
    ColumnUnavailable,
}

/// A complete original native roster; names and current values never replace units, nulls or scope proof.
pub struct MssqlNativeFieldRoster<'a> {
    sample: &'a NativeCounterSet,
    fields: Vec<(&'static MssqlNativeField, MssqlNativeFieldValue<'a>)>,
}
impl<'a> MssqlNativeFieldRoster<'a> {
    pub fn from_sample(
        sample: &'a NativeCounterSet,
        object: &'static str,
        fields: &'static [MssqlNativeField],
    ) -> Result<Self> {
        if !sample.is_valid()
            || sample.scope != MeasurementScope::Server
            || sample.identity.qualifiers.len() != 1
            || sample.identity.qualifiers.get("native_object").map(String::as_str) != Some(object)
            || !is_bigint(&sample.identity.id)
            || !sample.ratios.is_empty()
            || !sample.ratio_gaps.is_empty()
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let unavailable = missing_columns(sample, "unavailable_columns", fields)?;
        let native_null = missing_columns(sample, "native_null_columns", fields)?;
        if !unavailable.is_disjoint(&native_null)
            || sample.properties.keys().any(|name| {
                !matches!(name.as_str(), "unavailable_columns" | "native_null_columns")
                    && !fields.iter().any(|field| {
                        field.name == name
                            && matches!(
                                field.kind,
                                IntegerProperty
                                    | TextProperty
                                    | BooleanProperty
                                    | MssqlNativeFieldKind::UnqualifiedCounter { .. }
                            )
                    })
            })
            || sample.counters.iter().any(|counter| {
                !fields.iter().any(|field| {
                    field.name == counter.key && matches!(field.kind, MssqlNativeFieldKind::Counter { .. })
                })
            })
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let fields = fields
            .iter()
            .map(|field| {
                let value = read_field(
                    sample,
                    object,
                    field,
                    unavailable.contains(field.name),
                    native_null.contains(field.name),
                )?;
                Ok((field, value))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { sample, fields })
    }
    pub fn native_id(&self) -> &'a str {
        &self.sample.identity.id
    }
    pub fn sample(&self) -> &'a NativeCounterSet {
        self.sample
    }
    pub fn field(&self, field: &MssqlNativeField) -> Result<MssqlNativeFieldValue<'a>> {
        self.fields
            .iter()
            .find(|(candidate, _)| *candidate == field)
            .map(|(_, value)| *value)
            .ok_or_else(|| culprit_model::locate_error!(invalid()))
    }
    pub fn named(&self, name: &str) -> Option<MssqlNativeFieldValue<'a>> {
        self.fields.iter().find(|(field, _)| field.name == name).map(|(_, value)| *value)
    }
    /// `None` if the row has no such count, or none that can be trusted.
    pub fn counted(&self, name: &str) -> Option<u64> {
        match self.named(name)? {
            MssqlNativeFieldValue::Counter(count) => Some(count),
            _ => None,
        }
    }
}

fn read_field<'a>(
    sample: &'a NativeCounterSet,
    object: &str,
    field: &MssqlNativeField,
    unavailable: bool,
    native_null: bool,
) -> Result<MssqlNativeFieldValue<'a>> {
    use MssqlNativeFieldValue as Value;
    if unavailable || native_null {
        if matches!(field.kind, Identity)
            || unavailable && field.required_column
            || sample.properties.contains_key(field.name)
            || sample.counters.iter().any(|counter| counter.key == field.name)
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        return Ok(if unavailable { Value::ColumnUnavailable } else { Value::NativeNull });
    }
    let property = || sample.properties.get(field.name).map(String::as_str);
    let observed = |valid: fn(&str) -> bool| {
        property()
            .filter(|value| valid(value))
            .map(Value::Observed)
            .ok_or_else(|| culprit_model::locate_error!(invalid()))
    };
    match field.kind {
        Identity => Ok(Value::Observed(&sample.identity.id)),
        MssqlNativeFieldKind::Counter { unit, nature } => {
            let counter = sample
                .sample(field.name, object, field.name, unit, nature)
                .filter(|counter| {
                    counter.native_instance.is_none()
                        && counter.native_type.is_none()
                        && counter.reset == ResetMarker::Unknown
                })
                .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
            match &counter.value {
                MeasurementValue::Integer(value) if value.as_i64().is_some() => Ok(Value::Counter(value.get())),
                _ => Err(culprit_model::locate_error!(invalid())),
            }
        }
        MssqlNativeFieldKind::UnqualifiedCounter { required_global_trace_flag, .. } => {
            let native_value = property().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
            culprit_model::Counter::parse_i64(native_value).ok_or_else(|| culprit_model::locate_error!(invalid()))?;
            Ok(Value::Unqualified { native_value, required_global_trace_flag })
        }
        IntegerProperty => observed(is_bigint),
        TextProperty => observed(|value| !value.is_empty() && !value.chars().any(char::is_control)),
        BooleanProperty => observed(|value| matches!(value, "0" | "1")),
    }
}

fn missing_columns(
    sample: &NativeCounterSet,
    key: &str,
    fields: &'static [MssqlNativeField],
) -> Result<BTreeSet<&'static str>> {
    let Some(raw) = sample.properties.get(key) else { return Ok(BTreeSet::new()) };
    let names: Vec<String> = serde_json::from_str(raw).map_err(|_| culprit_model::locate_error!(invalid()))?;
    if names.is_empty() || names.len() > fields.len() {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let mut columns = BTreeSet::new();
    for name in names {
        let field =
            fields.iter().find(|field| field.name == name).ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        if !columns.insert(field.name) {
            return Err(culprit_model::locate_error!(invalid()));
        }
    }
    Ok(columns)
}
fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}
