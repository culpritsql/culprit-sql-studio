//! The same bounded persisted catalog companion serves heap/table and named-index native projections.
use crate::catalog::indexes::{
    MAX_MSSQL_CONFIGURATION_PARTITIONS, MssqlIndexConfiguration, MssqlIndexSnapshot, MssqlPartitionCompression,
    MssqlStoredIndexOptions,
};
use crate::catalog::reads::optional_columns::{OptionalColumn, OptionalColumns};
use crate::catalog::set_aside::SMALL_INSERT;
use crate::catalog::sql::CatalogWindow;
use crate::catalog::tables::MssqlTableSnapshot;
use crate::catalog::visibility::code;
use crate::rights::HAS_DEFINITION;
use crate::row::{NativeRow, invalid_data, optional_boolean, optional_text};
use culprit_model::Result;
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_mssql_portable::reports::catalog::MssqlCatalogAvailability;
use culprit_mssql_portable::reports::catalog::MssqlIndexParentKind;
use culprit_protocol::CollectionStop;
const PARTITION_JSON_BYTES: usize = 32 * 1024;

const OPTIONS: [OptionalColumn; 5] = [
    OptionalColumn::new("sys.indexes", "fill_factor", "tinyint", 9),
    OptionalColumn::new("sys.indexes", "is_padded", "bit", 9),
    OptionalColumn::new("sys.indexes", "ignore_dup_key", "bit", 9),
    OptionalColumn::new("sys.indexes", "allow_row_locks", "bit", 9),
    OptionalColumn::new("sys.indexes", "allow_page_locks", "bit", 9),
];
/// What tells one partition from another. Without them, its compression belongs to nothing.
const IDENTITY: [OptionalColumn; 5] = [
    OptionalColumn::new("sys.partitions", "object_id", "int", 9),
    OptionalColumn::new("sys.partitions", "index_id", "int", 9),
    OptionalColumn::new("sys.partitions", "partition_number", "int", 9),
    OptionalColumn::new("sys.partitions", "partition_id", "bigint", 9),
    OptionalColumn::new("sys.partitions", "hobt_id", "bigint", 9),
];
/// Each with what the JSON of a partition calls it.
const COMPRESSION: [(OptionalColumn, &str); 4] = [
    (OptionalColumn::new("sys.partitions", "data_compression", "tinyint", 10), "data_compression"),
    (
        OptionalColumn::new("sys.partitions", "data_compression_desc", "nvarchar(60)", 10),
        "data_compression_description",
    ),
    (OptionalColumn::new("sys.partitions", "xml_compression", "bit", 16), "xml_compression"),
    (OptionalColumn::new("sys.partitions", "xml_compression_desc", "varchar(3)", 16), "xml_compression_description"),
];

/// The heaps of tables have no options.
pub fn columns(options: bool) -> impl Iterator<Item = OptionalColumn> {
    OPTIONS
        .into_iter()
        .filter(move |_| options)
        .chain(IDENTITY)
        .chain(COMPRESSION.into_iter().map(|(column, _)| column))
}

/// The row as a server with these columns sends it.
#[cfg(any(test, feature = "native-test-support"))]
pub fn on(row: &NativeRow, release: &OptionalColumns) -> NativeRow {
    let fields = COMPRESSION.map(|(column, _)| (format!("configuration_{}_availability", column.name), column));
    let fields: Vec<_> = fields.iter().map(|(field, column)| (field.as_str(), *column)).collect();
    crate::catalog::reads::optional_columns::fixture::with_codes(row, release, &fields)
}

fn has_partitions(columns: &OptionalColumns) -> bool {
    columns.availability_of_all(&IDENTITY) == MssqlCatalogAvailability::Available
}

/// The statement before the one about the objects. It reads the partitions of all of them once: the server finds a
/// partition by its own number only, so a question for each index reads those of the whole database every time. With 5,000
/// tables, that was more than half of the work.
pub fn partitions(index: bool, window: CatalogWindow, columns: &OptionalColumns) -> String {
    if !has_partitions(columns) {
        return String::new();
    }
    let fields = COMPRESSION.map(|(column, alias)| format!("{alias} {} NULL,", column.kind)).concat();
    let values = COMPRESSION.map(|(column, _)| columns.value(column, "cp")).join(",");
    format!(
        "DECLARE @partition TABLE(object_id int NOT NULL,index_id int NOT NULL,partition_number int NOT NULL,partition_id bigint NOT NULL,
 hobt_id bigint NULL,{fields}PRIMARY KEY(object_id,index_id,partition_number,partition_id));
INSERT @partition SELECT TOP (@every) cp.object_id,cp.index_id,cp.partition_number,cp.partition_id,cp.hobt_id,{values}
 FROM sys.partitions cp WHERE cp.index_id{} AND cp.partition_number<={}{} {SMALL_INSERT};
",
        if index { ">0" } else { "=0" },
        MAX_MSSQL_CONFIGURATION_PARTITIONS + 1,
        window.objects("AND", "cp.object_id")
    )
}

/// The fields of a row about an index, or about the heap of a table.
pub fn projection(index: bool, parent_alias: &str, columns: &OptionalColumns) -> String {
    let mut fields = Vec::new();
    if index {
        for option in OPTIONS {
            let (value, name) = (columns.value(option, "i"), option.name);
            fields.push(format!(
                "{value} AS configuration_{name},{} AS configuration_{name}_availability",
                columns.code(option)
            ));
        }
    }
    let count = MAX_MSSQL_CONFIGURATION_PARTITIONS + 1;
    let index_id = if index { "i.index_id" } else { "0" };
    let rows = if has_partitions(columns) {
        let rows = format!(
            "ISNULL((SELECT TOP({count}) cp.object_id,cp.index_id,CONVERT(varchar(20),cp.partition_id) AS partition_id,cp.partition_number,CONVERT(varchar(20),cp.hobt_id) AS hobt_id,{} FROM @partition cp WHERE cp.object_id={parent_alias}.object_id AND cp.index_id={index_id} ORDER BY cp.partition_number FOR JSON PATH,INCLUDE_NULL_VALUES),N'[]')",
            COMPRESSION.map(|(_, alias)| format!("cp.{alias}")).join(",")
        );
        // The partitions were read before. A table that isn't a heap any more has none of them.
        if index { rows } else { format!("CASE WHEN {HAS_DEFINITION}=1 AND i.is_heap=1 THEN {rows} ELSE N'[]' END") }
    } else {
        "CAST(NULL AS nvarchar(max))".into()
    };
    fields.push(format!("{rows} AS configuration_partitions"));
    let identity = code(columns.availability_of_all(&IDENTITY));
    fields.push(format!("{identity} AS configuration_partition_identity_availability"));
    fields.extend(
        COMPRESSION
            .map(|(column, _)| format!("{} AS configuration_{}_availability", columns.code(column), column.name)),
    );
    fields.join(",")
}

pub fn index(row: &NativeRow, index: &MssqlIndexSnapshot) -> Result<Box<MssqlIndexConfiguration>> {
    decode(
        row,
        NativeOwner {
            kind: index.parent_kind,
            object: index.parent_object.clone(),
            parent_schema: index.parent_schema.clone(),
            parent_name: index.parent_name.clone(),
            modified: index.parent_modified_without_offset.clone(),
            index_id: index.index_id,
            index_name: Some(index.name.clone()),
            type_code: index.type_code,
        },
        Some(options(row)?),
    )
    .map(Box::new)
}
pub fn heap(row: &NativeRow, table: &MssqlTableSnapshot) -> Result<Option<Box<MssqlIndexConfiguration>>> {
    let configuration = decode(
        row,
        NativeOwner {
            kind: MssqlIndexParentKind::Table,
            object: table.identity.clone(),
            parent_schema: table.schema.clone(),
            parent_name: table.name.clone(),
            modified: table.modified_without_offset.clone(),
            index_id: 0,
            index_name: None,
            type_code: 0,
        },
        None,
    )?;
    if table.is_heap != Some(true) {
        return if configuration.partitions.is_empty() { Ok(None) } else { Err(invalid_data()) };
    }
    Ok(Some(Box::new(configuration)))
}
struct NativeOwner {
    kind: MssqlIndexParentKind,
    object: MssqlObjectIdentity,
    parent_schema: String,
    parent_name: String,
    modified: String,
    index_id: u32,
    index_name: Option<String>,
    type_code: u32,
}

fn decode(
    row: &NativeRow,
    owner: NativeOwner,
    options: Option<MssqlStoredIndexOptions>,
) -> Result<MssqlIndexConfiguration> {
    let availability = |name| crate::catalog::visibility::availability(row, name);
    let partition_identity_availability = availability("configuration_partition_identity_availability")?;
    let partitions: Vec<MssqlPartitionCompression> = if let Some(raw) = optional_text(row, "configuration_partitions")?
    {
        if raw.len() > PARTITION_JSON_BYTES {
            return Err(CollectionStop::ByteLimit.error());
        }
        serde_json::from_str(&raw).map_err(|_| invalid_data())?
    } else if partition_identity_availability == MssqlCatalogAvailability::Available {
        return Err(invalid_data());
    } else {
        vec![]
    };
    if partitions.len() > MAX_MSSQL_CONFIGURATION_PARTITIONS + 1 {
        return Err(invalid_data());
    }
    let mut configuration = MssqlIndexConfiguration {
        parent_kind: owner.kind,
        parent_object: owner.object,
        parent_schema: owner.parent_schema,
        parent_name: owner.parent_name,
        parent_modified_without_offset: owner.modified,
        index_id: owner.index_id,
        name: owner.index_name,
        type_code: owner.type_code,
        options,
        partition_identity_availability,
        data_compression_availability: availability("configuration_data_compression_availability")?,
        data_compression_description_availability: availability("configuration_data_compression_desc_availability")?,
        xml_compression_availability: availability("configuration_xml_compression_availability")?,
        xml_compression_description_availability: availability("configuration_xml_compression_desc_availability")?,
        partitions_complete: partition_identity_availability == MssqlCatalogAvailability::Available
            && partitions.len() <= MAX_MSSQL_CONFIGURATION_PARTITIONS,
        partitions,
    };
    if !configuration.partition_rows_are_valid() {
        return Err(invalid_data());
    }
    configuration.partitions.truncate(MAX_MSSQL_CONFIGURATION_PARTITIONS);
    configuration.is_valid().then_some(configuration).ok_or_else(invalid_data)
}
fn options(row: &NativeRow) -> Result<MssqlStoredIndexOptions> {
    let availability =
        |name| crate::catalog::visibility::availability(row, &format!("configuration_{name}_availability"));
    let boolean = |name| optional_boolean(row, &format!("configuration_{name}"));
    Ok(MssqlStoredIndexOptions {
        fill_factor_availability: availability("fill_factor")?,
        fill_factor: crate::row::optional_code::<u8>(row, "configuration_fill_factor")?,
        padded_availability: availability("is_padded")?,
        padded: boolean("is_padded")?,
        ignore_duplicate_key_availability: availability("ignore_dup_key")?,
        ignore_duplicate_key: boolean("ignore_dup_key")?,
        allow_row_locks_availability: availability("allow_row_locks")?,
        allow_row_locks: boolean("allow_row_locks")?,
        allow_page_locks_availability: availability("allow_page_locks")?,
        allow_page_locks: boolean("allow_page_locks")?,
    })
}
