//! One declaration drives typed projection, deployment mappings and exact verification columns.
use super::projection;
use super::projection::{KustoType, ScalarType};
use super::response::Column;
use culprit_model::{Result, error_detail::DeliveryProblem};
use serde_json::Value;
#[cfg(feature = "write")]
use serde_json::json;
use std::collections::BTreeSet;

const MAX_COLUMNS: usize = 128;

use culprit_evidence::analytical::RowProjection;
pub use culprit_evidence::analytical::schema::Field;
pub use culprit_evidence::analytical::schema::OutputColumn;
use culprit_evidence::analytical::schema::encode_row;
use culprit_evidence::analytical::schema::{LogicalSchema, ProjectedRow};
fn has_presence(field: Field) -> bool {
    field.nullable && field.kind == ScalarType::String
}
pub struct Schema {
    table: &'static str,
    fields: Vec<Field>,
    columns: Vec<OutputColumn>,
    digest: culprit_model::Digest,
}
impl Schema {
    pub fn new(table: &'static str, fields: impl IntoIterator<Item = Field>) -> Result<Self> {
        Self::from_logical(LogicalSchema::new(table, fields)?)
    }
    pub fn from_logical(logical: LogicalSchema) -> Result<Self> {
        let table = logical.table();
        let fields = logical.fields().to_vec();
        let mut columns = Vec::new();
        for field in &fields {
            if has_presence(*field) {
                columns.push(OutputColumn {
                    name: format!("Has{}", field.name),
                    kind: ScalarType::Bool,
                    nullable: false,
                });
            }
            columns.push(OutputColumn {
                name: field.name.into(),
                kind: field.kind,
                nullable: field.nullable && field.kind != ScalarType::String,
            });
        }
        let mut names = BTreeSet::new();
        if columns.len() > MAX_COLUMNS || columns.iter().any(|column| !names.insert(&column.name)) {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let bytes = serde_json::to_vec(&(logical.digest(), "adx-json-presence-100ns-v1"))
            .map_err(|_| DeliveryProblem::Integrity.error())?;
        Ok(Self { table, fields, columns, digest: culprit_evidence::adapter_registration::sha256_digest(&bytes) })
    }
    pub fn table(&self) -> &str {
        self.table
    }
    pub fn digest(&self) -> &str {
        self.digest.as_str()
    }
    pub fn columns(&self) -> &[OutputColumn] {
        &self.columns
    }
    pub fn project(&self, source: &ProjectedRow) -> Result<Vec<Value>> {
        let mut values = Vec::with_capacity(self.columns.len());
        for field in &self.fields {
            let value = field.value(source)?;
            if has_presence(*field) {
                values.push(Value::Bool(!value.is_null()));
                values.push(if value.is_null() {
                    Value::String(String::new())
                } else {
                    projection::source(field.kind, value, false)?
                });
            } else {
                values.push(projection::source(field.kind, value, field.nullable)?);
            }
        }
        Ok(values)
    }
    pub fn returned_digest(&self, values: &[Value]) -> Result<[u8; 32]> {
        projection::digest(&self.returned_values(values)?)
    }
    fn returned_values(&self, values: &[Value]) -> Result<Vec<Value>> {
        if values.len() != self.columns.len() {
            return Err(DeliveryProblem::Integrity.error());
        }
        self.columns
            .iter()
            .zip(values)
            .map(|(column, value)| projection::returned(column.kind, value, column.nullable))
            .collect::<Result<Vec<_>>>()
    }
    pub fn logical_values(&self, values: &[Value]) -> Result<serde_json::Map<String, Value>> {
        let normalized = self.returned_values(values)?;
        let mut position = 0;
        let mut logical = serde_json::Map::new();
        for field in &self.fields {
            let value = if has_presence(*field) {
                let present = normalized[position].as_bool().ok_or_else(|| DeliveryProblem::Integrity.error())?;
                position += 1;
                let value = normalized[position].clone();
                if present {
                    value
                } else {
                    if value.as_str() != Some("") {
                        return Err(DeliveryProblem::Integrity.error());
                    }
                    Value::Null
                }
            } else {
                normalized[position].clone()
            };
            logical.insert(field.name.into(), value);
            position += 1;
        }
        Ok(logical)
    }
    pub fn encode(&self, values: &[Value]) -> Result<Vec<u8>> {
        encode_row(&self.columns, values)
    }
    pub fn verification_columns(&self) -> Vec<Column> {
        self.columns
            .iter()
            .map(|column| Column {
                column_name: column.name.clone(),
                column_type: column.kind.verification_type().into(),
            })
            .collect()
    }
    pub fn verification_projection(&self) -> String {
        self.columns
            .iter()
            .map(|column| {
                if column.kind.verification_type() == "string" && column.kind != ScalarType::String {
                    format!("{}=tostring({})", column.name, column.name)
                } else {
                    column.name.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
    #[cfg(feature = "write")]
    pub fn create_table(&self) -> String {
        format!(
            ".create table {} ({})",
            self.table,
            self.columns
                .iter()
                .map(|column| format!("{}:{}", column.name, column.kind.kusto_type()))
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
    #[cfg(feature = "write")]
    pub fn mapping_name(&self) -> String {
        format!("{}Mapping", self.table)
    }
    #[cfg(feature = "write")]
    pub fn create_mapping(&self) -> Result<String> {
        let mapping = self.columns.iter().map(|column| json!({"column":column.name,"datatype":column.kind.kusto_type(),"Properties":{"Path":format!("$.{}",column.name)}})).collect::<Vec<_>>();
        let text = serde_json::to_string(&mapping).map_err(|_| DeliveryProblem::Integrity.error())?;
        Ok(format!(".create table {} ingestion json mapping '{}' '{}'", self.table, self.mapping_name(), text))
    }
}
impl RowProjection for Schema {
    fn from_logical(schema: LogicalSchema) -> Result<Self> {
        Self::from_logical(schema)
    }
    fn logical_values(&self, values: &[Value]) -> Result<serde_json::Map<String, Value>> {
        self.logical_values(values)
    }
    fn table(&self) -> &str {
        self.table()
    }
    fn digest(&self) -> &str {
        self.digest()
    }
    fn columns(&self) -> &[OutputColumn] {
        self.columns()
    }
    fn column_type(&self, column: &OutputColumn) -> String {
        column.kind.kusto_type().into()
    }
    /// Kusto keeps the time of an ingestion beside the columns, as long as the table's policy says so.
    fn filled_by_the_warehouse(&self) -> &[(&'static str, &'static str)] {
        &[]
    }
    fn project(&self, source: &ProjectedRow) -> Result<Vec<Value>> {
        self.project(source)
    }
    fn encode(&self, values: &[Value]) -> Result<Vec<u8>> {
        self.encode(values)
    }
    fn returned_digest(&self, values: &[Value]) -> Result<[u8; 32]> {
        self.returned_digest(values)
    }
}
