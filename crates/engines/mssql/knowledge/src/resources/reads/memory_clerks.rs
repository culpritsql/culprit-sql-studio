//! Current component allocations, grouped by the native clerk type, name and memory node.
//!
//! `sys.dm_os_memory_clerks` describes the database-engine instance, including when an Azure pool member is the
//! access route. Callers must establish native resource identity and visibility before claiming complete coverage.
//! These rows establish neither a database's allocation nor a query owner. Allocation dimensions can overlap;
//! reserved, committed, page and locked memory must not be added into an invented total.
//!
//! SQL Server 2012+ supplies the selected columns. Permissions are native: VIEW SERVER STATE before SQL Server
//! 2022, VIEW SERVER PERFORMANCE STATE from 2022; Azure SQL requirements depend on service objective and pool.
//! https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-memory-clerks-transact-sql
//! https://learn.microsoft.com/azure/azure-sql/database-watcher-data
//!
//! The result cap bounds transport/materialization, not server work: the server visits every native clerk.
//! Qualify that cost under load before enabling a production profile. There is no memory-object traversal or DBCC.
use crate::row::NativeRow;
use crate::row::{invalid_data, optional_text};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet};
use culprit_model::plan::digest;
use culprit_model::{MeasurementScope, NativeIdentity, Result};
use culprit_protocol::CollectionStop;
use std::collections::{BTreeMap, BTreeSet};

pub const MIN_SQL_SERVER_MAJOR: u16 = 11;
use crate::resources::MSSQL_MEMORY_CLERK_OBJECT as NATIVE_OBJECT;
pub const MAX_CLERK_GROUPS: usize = 4096;
const TYPE_COLUMN: &str = "type";
const NAME_COLUMN: &str = "name";
const NODE_COLUMN: &str = "memory_node_id";
const PAGE_SIZE_COLUMN: &str = "page_size_in_bytes";
const ALL_COLUMN: &str = "all_groups";

enum Aggregation {
    Sum,
    Minimum(&'static str),
    Maximum(&'static str),
    Count,
}
pub struct Field {
    key: &'static str,
    unit: CounterUnit,
    aggregation: Aggregation,
}
impl Field {
    pub fn key(&self) -> &'static str {
        self.key
    }
    pub fn counts_rows(&self) -> bool {
        matches!(self.aggregation, Aggregation::Count)
    }
    pub fn column(&self) -> &'static str {
        match self.aggregation {
            Aggregation::Sum => self.key,
            Aggregation::Minimum(column) | Aggregation::Maximum(column) => column,
            Aggregation::Count => "COUNT_BIG(*)",
        }
    }
    pub fn projection(&self) -> String {
        let column = self.column();
        let aggregate = match self.aggregation {
            Aggregation::Sum => format!("SUM(CONVERT(decimal(38,0),{column}))"),
            Aggregation::Minimum(_) => format!("MIN({column})"),
            Aggregation::Maximum(_) => format!("MAX({column})"),
            Aggregation::Count => return format!("CONVERT(varchar(40),COUNT_BIG(*)) AS {}", self.key),
        };
        // A masked or unavailable value in one clerk makes the corresponding grouped value unknown.
        format!("CASE WHEN COUNT_BIG({column})=COUNT_BIG(*) THEN CONVERT(varchar(40),{aggregate}) END AS {}", self.key)
    }
}
pub const FIELDS: &[Field] = &[
    Field { key: "clerk_count", unit: CounterUnit::Count, aggregation: Aggregation::Count },
    Field { key: "pages_kb", unit: CounterUnit::Kibibytes, aggregation: Aggregation::Sum },
    Field { key: "virtual_memory_reserved_kb", unit: CounterUnit::Kibibytes, aggregation: Aggregation::Sum },
    Field { key: "virtual_memory_committed_kb", unit: CounterUnit::Kibibytes, aggregation: Aggregation::Sum },
    Field { key: "awe_allocated_kb", unit: CounterUnit::Kibibytes, aggregation: Aggregation::Sum },
    Field { key: "shared_memory_reserved_kb", unit: CounterUnit::Kibibytes, aggregation: Aggregation::Sum },
    Field { key: "shared_memory_committed_kb", unit: CounterUnit::Kibibytes, aggregation: Aggregation::Sum },
    Field {
        key: "minimum_page_size_in_bytes",
        unit: CounterUnit::Bytes,
        aggregation: Aggregation::Minimum(PAGE_SIZE_COLUMN),
    },
    Field {
        key: "maximum_page_size_in_bytes",
        unit: CounterUnit::Bytes,
        aggregation: Aggregation::Maximum(PAGE_SIZE_COLUMN),
    },
];

/// The clerks go into a small table with the key of their groups, and the groups into another one with the largest first. So
/// the server reads both in the order that it needs, and neither sorts nor hashes: that would take query memory, for which
/// this read would have to wait while memory is short.
pub fn query() -> String {
    let fields = FIELDS.iter().map(Field::projection).collect::<Vec<_>>().join(",");
    let values = FIELDS.iter().map(Field::key).collect::<Vec<_>>();
    let texts = values.iter().map(|value| format!("{value} varchar(40) NULL")).collect::<Vec<_>>().join(",");
    let values = values.join(",");
    let columns: BTreeSet<_> = FIELDS.iter().filter(|field| !field.counts_rows()).map(Field::column).collect();
    let declared = columns.iter().map(|column| format!("{column} bigint NULL")).collect::<Vec<_>>().join(",");
    let columns = columns.into_iter().collect::<Vec<_>>().join(",");
    // Binary keys preserve case/trailing spaces and make grouping independent of the member database's collation.
    format!(
        "DECLARE /* culprit */ @every bigint=9223372036854775807;
DECLARE @clerks TABLE(type_key varbinary(120) NOT NULL,name_key varbinary(512) NOT NULL,{NODE_COLUMN} smallint NOT NULL,
 clerk int IDENTITY,{declared},PRIMARY KEY(type_key,name_key,{NODE_COLUMN},clerk));
INSERT @clerks(type_key,name_key,{NODE_COLUMN},{columns})
SELECT TOP (@every) CONVERT(varbinary(120),{TYPE_COLUMN}),CONVERT(varbinary(512),{NAME_COLUMN}),{NODE_COLUMN},{columns}
FROM {NATIVE_OBJECT} OPTION(MAXDOP 1,OPTIMIZE FOR(@every=1));
DECLARE @groups TABLE(pages bigint NOT NULL,place int IDENTITY,type_key varbinary(120) NOT NULL,
 name_key varbinary(512) NOT NULL,{NODE_COLUMN} smallint NOT NULL,{texts},PRIMARY KEY(pages DESC,place));
INSERT @groups(pages,type_key,name_key,{NODE_COLUMN},{values})
SELECT TOP (@every) ISNULL(SUM(pages_kb),0),type_key,name_key,{NODE_COLUMN},{fields}
FROM @clerks GROUP BY type_key,name_key,{NODE_COLUMN} OPTION(ORDER GROUP,MAXDOP 1,OPTIMIZE FOR(@every=1));
DECLARE @all bigint=(SELECT COUNT_BIG(*) FROM @groups);
SELECT TOP (@P1) CONVERT(nvarchar(60),type_key) AS {TYPE_COLUMN},CONVERT(nvarchar(256),name_key) AS {NAME_COLUMN},
 {NODE_COLUMN},{values},@all AS {ALL_COLUMN} FROM @groups ORDER BY pages DESC,place OPTION(MAXDOP 1)"
    )
}

/// The groups with the most memory, and how many there are.
#[derive(Debug)]
pub struct Clerks {
    pub largest: Vec<NativeCounterSet>,
    pub all: u64,
}

/// The caller owns the borrowed reader through confirmed completion/cancellation; this function never retries.
pub async fn read<R: SqlServerSession>(reader: &mut R, limit: usize) -> Result<Clerks> {
    let limit = limit.min(MAX_CLERK_GROUPS);
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    let rows = reader
        .query(&query(), vec![SqlParameter::Integer(limit as i64)], limit)
        .await
        .map_err(ReadError::into_error)?;
    let Some(first) = rows.first() else {
        return Err(CollectionStop::SourceUnavailable.error());
    };
    let all = crate::row::code(first, ALL_COLUMN)?;
    let mut seen = BTreeSet::new();
    let largest = rows
        .iter()
        .map(|row| {
            let sample = decode(row)?;
            if !seen.insert(sample.identity.clone()) {
                return Err(invalid_data());
            }
            Ok(sample)
        })
        .collect::<Result<Vec<_>>>()?;
    // A server that counts fewer than it shows has no list that anybody can trust.
    if all < largest.len() as u64 {
        return Err(invalid_data());
    }
    Ok(Clerks { largest, all })
}

pub fn decode(row: &NativeRow) -> Result<NativeCounterSet> {
    let clerk_type = optional_text(row, TYPE_COLUMN)?.filter(|value| !value.is_empty()).ok_or_else(invalid_data)?;
    let clerk_name = optional_text(row, NAME_COLUMN)?.ok_or_else(invalid_data)?;
    let node = crate::row::code::<i16>(row, NODE_COLUMN)?;
    if clerk_type.chars().count() > 60 || clerk_name.encode_utf16().count() > 256 {
        return Err(invalid_data());
    }
    let identity = NativeIdentity::new(&clerk_type)
        .qualified("native_object", NATIVE_OBJECT)
        .qualified(NODE_COLUMN, node.to_string())
        .qualified("name_sha256", digest(clerk_name.as_bytes()));
    let counters = FIELDS
        .iter()
        .filter_map(|field| match scalar(row, field.key) {
            Ok(Some(value)) if matches!(field.aggregation, Aggregation::Count) && value == 0 => {
                Some(Err(invalid_data()))
            }
            Ok(Some(value)) => Some(Ok(NativeCounterSample::gauge(
                field.key,
                value,
                field.unit,
                MeasurementScope::Server,
                NATIVE_OBJECT,
                field.column(),
            ))),
            Ok(None) if matches!(field.aggregation, Aggregation::Count) => Some(Err(invalid_data())),
            Ok(None) => None,
            Err(error) => Some(Err(error)),
        })
        .collect::<Result<Vec<_>>>()?;
    let sample = NativeCounterSet {
        ratios: Vec::new(),
        ratio_gaps: Vec::new(),
        identity,
        scope: MeasurementScope::Server,
        counters,
        properties: BTreeMap::from([
            (TYPE_COLUMN.into(), clerk_type),
            (NAME_COLUMN.into(), clerk_name),
            (NODE_COLUMN.into(), node.to_string()),
            ("aggregation".into(), "clerk-type-name-and-memory-node".into()),
        ]),
    };
    if !sample.is_valid() {
        return Err(invalid_data());
    }
    Ok(sample)
}
fn scalar(row: &NativeRow, column: &str) -> Result<Option<u64>> {
    optional_text(row, column)?.map(|value| value.parse::<u64>().map_err(|_| invalid_data())).transpose()
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod tests;
