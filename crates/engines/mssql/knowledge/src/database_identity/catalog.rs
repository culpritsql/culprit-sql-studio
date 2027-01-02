//! Select the catalog row by this batch's original current name; catalog IDs never become DMV IDs.
//! This locator does not establish a database incarnation. Existing native member/GUID/final guards do.
pub const BINDING: &str = include_str!("catalog_binding.sql");
pub const CURRENT_DATABASE_ID: &str = "@culprit_catalog_current_id";
pub const CURRENT_DATABASE_NAME: &str = "@culprit_catalog_current_name";

/// The row of the connected database, once [`read_row`] has read it. Without such a row it's empty.
pub const ROW: &str = "(SELECT @culprit_catalog_row_id AS database_id,@culprit_catalog_row_name AS name,@culprit_catalog_row_created AS create_date WHERE @culprit_catalog_row_id IS NOT NULL)";
pub const ROW_COMPATIBILITY_LEVEL: &str = "@culprit_catalog_row_level";

pub fn bind(sql: &str) -> String {
    format!("{BINDING}{sql}")
}

/// Reads the row of the connected database for the next statement of the batch. `sys.databases` stands for many tables. One
/// statement that joins it with other views took SQL Server 2025 twice as long to compile as both of these together. If the
/// login doesn't see the row, all of the variables stay empty.
pub fn read_row(hints: &str) -> String {
    format!(
        "DECLARE /* culprit */ @culprit_catalog_row_id int,@culprit_catalog_row_name sysname,@culprit_catalog_row_created datetime,@culprit_catalog_row_level tinyint;
SELECT /* culprit */ @culprit_catalog_row_id=database_id,@culprit_catalog_row_name=name,@culprit_catalog_row_created=create_date,@culprit_catalog_row_level=compatibility_level
 FROM sys.databases WHERE {} {hints};
",
        predicate("")
    )
}

/// Alias is a fixed provider-owned SQL identifier, never a database name or native/user value.
pub fn predicate(alias: &str) -> String {
    if alias.is_empty() {
        format!("name={CURRENT_DATABASE_NAME}")
    } else {
        format!("{alias}.name={CURRENT_DATABASE_NAME}")
    }
}

#[cfg(test)]
mod tests;
