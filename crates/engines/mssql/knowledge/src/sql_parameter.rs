//! Bound input values used by SQL Server read declarations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SqlParameter {
    Binary8([u8; 8]),
    Integer(i64),
    Text(String),
}
