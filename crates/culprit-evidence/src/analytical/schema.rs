//! Logical analytical fields shared by every warehouse. Physical layouts belong to the destination adapter.
use super::projection;
use super::projection::ScalarType;
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub fn cell(value: &(impl Serialize + ?Sized)) -> Result<Value> {
    serde_json::to_value(value)
        .map_err(|_| locate_error!(DeliveryProblem::Integrity.error(), "evidence.projection.cell"))
}

/// Complete columns may still describe a native representation this reader cannot reconstruct.
/// Missing cells are rejected by ReadCell before this point.
fn decode_native<T: serde::de::DeserializeOwned>(data: Value) -> culprit_protocol::DecodedProjection<T> {
    use culprit_protocol::{DecodedProjection as Decoded, EvidenceGapReason};
    match serde_json::from_value(data) {
        Ok(value) => Decoded::Record(Box::new(value)),
        Err(_) => Decoded::Unavailable(EvidenceGapReason::NativeRepresentationRequired),
    }
}

/// A complete projection supplies a cell for every declared column. A nullable value
/// is explicit, so a missing producer cannot silently publish a null measurement.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(transparent)]
pub struct ProjectedRow {
    cells: BTreeMap<&'static str, Value>,
}

impl ProjectedRow {
    pub fn get(&self, column: &str) -> Option<&Value> {
        self.cells.get(column)
    }

    pub fn from_cells<const N: usize>(cells: [(&'static str, Value); N]) -> Result<Self> {
        let mut row = Self::default();
        row.extend(cells)?;
        Ok(row)
    }

    fn extend<const N: usize>(&mut self, cells: [(&'static str, Value); N]) -> Result<()> {
        let mut names = BTreeSet::new();
        if self.cells.len() + N > MAX_COLUMNS
            || cells.iter().any(|(name, _)| !identifier(name) || self.cells.contains_key(name) || !names.insert(*name))
        {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error(), "evidence.projection.columns"));
        }
        self.cells.extend(cells);
        Ok(())
    }
}

/// A borrowed cell retains absence until the decoder requests that field.
/// Nullable columns must carry an explicit null when their value is unknown.
#[derive(Clone, Copy)]
pub struct ReadCell<'row> {
    values: &'row serde_json::Map<String, Value>,
    column: &'static str,
}

impl<'row> ReadCell<'row> {
    fn supplied(self) -> Option<&'row Value> {
        self.values.get(self.column)
    }

    pub fn value(self) -> Result<&'row Value> {
        self.supplied().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))
    }

    pub fn text(self) -> Result<&'row str> {
        self.value()?.as_str().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))
    }

    pub fn optional_text(self) -> Result<Option<&'row str>> {
        match self.value()? {
            Value::Null => Ok(None),
            Value::String(value) => Ok(Some(value)),
            _ => Err(locate_error!(DeliveryProblem::Integrity.error())),
        }
    }

    pub fn decode_text<T: serde::de::DeserializeOwned>(self) -> Result<T> {
        let text = serde::de::value::StrDeserializer::<serde::de::value::Error>::new(self.text()?);
        T::deserialize(text).map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))
    }

    pub fn decode<T: serde::de::DeserializeOwned>(self) -> Result<T> {
        T::deserialize(self.value()?).map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))
    }
}

/// A single declaration binds typed projections, borrowed readback and destination column order.
macro_rules! columns {
    ($group:ident { $($member:ident => $name:tt : $presence:ident $kind:ident),+ $(,)? }) => {
        pub struct $group<Cell = serde_json::Value> {
            $(pub $member: Cell,)+
        }
        impl $group {
            pub const FIELDS: &'static [Field] = &[$(Field::$presence($name, ScalarType::$kind),)+];

            pub fn append_to(self, output: &mut ProjectedRow) -> Result<()> {
                output.extend([$(($name, self.$member),)+])
            }

            pub fn read(values: &serde_json::Map<String, Value>) -> $group<ReadCell<'_>> {
                $group { $($member: ReadCell { values, column: $name },)+ }
            }
        }
    };
}

pub mod activity;
pub mod capture;
pub mod control;
pub mod definitions;
pub mod derived;
pub mod facts;
pub mod queries;
pub mod samples;

pub const MAX_COLUMNS: usize = 128;
pub const MAX_WIRE_RECORD_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Serialize)]
pub struct Field {
    pub name: &'static str,
    pub kind: ScalarType,
    pub nullable: bool,
}
impl Field {
    pub fn value<'a>(&self, row: &'a ProjectedRow) -> Result<&'a Value> {
        row.get(self.name)
            .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error(), "evidence.projection.missing_column"))
    }

    pub const fn required(name: &'static str, kind: ScalarType) -> Self {
        Self { name, kind, nullable: false }
    }
    pub const fn optional(name: &'static str, kind: ScalarType) -> Self {
        Self { name, kind, nullable: true }
    }
}
#[derive(Clone)]
pub struct OutputColumn {
    pub name: String,
    pub kind: ScalarType,
    pub nullable: bool,
}
#[derive(Clone)]
pub struct LogicalSchema {
    table: &'static str,
    fields: Vec<Field>,
    digest: String,
}
impl LogicalSchema {
    pub fn new(table: &'static str, fields: impl IntoIterator<Item = Field>) -> Result<Self> {
        let fields: Vec<_> = fields.into_iter().take(MAX_COLUMNS + 1).collect();
        let mut names = BTreeSet::new();
        if !identifier(table)
            || fields.is_empty()
            || fields.len() > MAX_COLUMNS
            || fields.iter().any(|f| !identifier(f.name) || !names.insert(f.name))
        {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        }
        let bytes = serde_json::to_vec(&(
            table,
            &fields,
            projection::PROJECTION_NORMALIZATION_VERSION,
            super::prepared::PREPARATION_VERSION,
        ))
        .map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?;
        Ok(Self { table, fields, digest: culprit_model::plan::digest(&bytes) })
    }
    pub fn table(&self) -> &'static str {
        self.table
    }
    pub fn digest(&self) -> &str {
        &self.digest
    }
    pub fn fields(&self) -> &[Field] {
        &self.fields
    }
    pub fn columns(&self) -> Vec<OutputColumn> {
        self.fields.iter().map(|f| OutputColumn { name: f.name.into(), kind: f.kind, nullable: f.nullable }).collect()
    }
    pub fn project(&self, source: &ProjectedRow) -> Result<Vec<Value>> {
        self.fields.iter().map(|f| f.kind.source(f.value(source)?, f.nullable)).collect()
    }
    pub fn encode(&self, values: &[Value]) -> Result<Vec<u8>> {
        encode_row(&self.columns(), values)
    }
}
/// JSON containers remain exact JSON text in physical storage; typed analytical views can parse them after proof.
pub fn encode_row(columns: &[OutputColumn], values: &[Value]) -> Result<Vec<u8>> {
    if columns.len() != values.len() {
        return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.row_encode.column_count"));
    }
    let object = columns
        .iter()
        .zip(values)
        .map(|(column, value)| {
            let value = if column.kind == ScalarType::JsonContainer && !value.is_null() {
                Value::String(serde_json::to_string(value).map_err(|_| {
                    locate_error!(DeliveryProblem::Integrity.error(), "evidence.row_encode.json_column")
                })?)
            } else {
                value.clone()
            };
            Ok((column.name.clone(), value))
        })
        .collect::<Result<serde_json::Map<_, _>>>()?;
    let mut bytes = serde_json::to_vec(&object)
        .map_err(|_| locate_error!(DeliveryProblem::Integrity.error(), "evidence.row_encode.serialize"))?;
    if bytes.len() >= MAX_WIRE_RECORD_BYTES {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    bytes.push(b'\n');
    Ok(bytes)
}
pub fn identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.as_bytes()[0].is_ascii_alphabetic()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn omitted_columns_are_integrity_errors_even_when_their_values_are_nullable() {
        let schema = LogicalSchema::new("Evidence", [Field::optional("Unit", ScalarType::String)]).unwrap();
        let omitted = ProjectedRow::from_cells([("RenamedUnit", json!("ms"))]).unwrap();
        let unknown = ProjectedRow::from_cells([("Unit", Value::Null)]).unwrap();
        let measured = ProjectedRow::from_cells([("Unit", json!("ms"))]).unwrap();
        assert!(schema.project(&omitted).is_err());
        assert_eq!(schema.project(&unknown).unwrap(), [Value::Null]);
        assert_eq!(schema.project(&measured).unwrap(), [json!("ms")]);
    }

    #[test]
    fn a_rejected_group_cannot_replace_or_partially_extend_an_existing_projection() {
        let mut row = ProjectedRow::from_cells([("Count", json!(1))]).unwrap();
        let original = row.clone();
        assert!(row.extend([("Label", json!("X")), ("Count", json!(2))]).is_err());
        assert_eq!(row, original);
        assert!(row.extend([("Label", json!("X")), ("Label", Value::Null)]).is_err());
        assert_eq!(row, original);
    }
}
