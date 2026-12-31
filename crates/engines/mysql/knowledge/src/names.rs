//! How a statement compares the name of a database or of a table.
//!
//! `shop`, `Shop` and `shóp` can be three databases, and `stock` and `Stock` two tables in one of them. The server tells them
//! apart by their bytes. But the columns of its lists compare like words, without case and accents: whoever asks for `shop`
//! gets the sessions, statements and locks of all three. So
//!
//! - a statement compares a name as `BINARY`: `SCHEMA_NAME=CAST(? AS BINARY)`. The server uses its index for that as well, and
//!   on MySQL 8.4 it took the same 20 ms for 8,800 statements.
//! - a list that is joined or grouped by a name, or that names each only once, has it as `CAST(OBJECT_NAME AS BINARY) AS
//!   exact_name`.
//! - a statement that gives the whole key of a unique index also needs `USE INDEX ()`. See
//!   [`digest_errors_sql`](crate::scan::signals::digest_errors_sql).

#[cfg(test)]
mod tests;
