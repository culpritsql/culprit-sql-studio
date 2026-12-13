//! Bound input values used by SQL Server read declarations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SqlParameter {
    Binary8([u8; 8]),
    Integer(i64),
    Text(String),
}

/// Embed a fixed, declaration-owned statement in a Unicode SQL literal. Parameters
/// continue to travel separately, including when a batch is nested more than once.
pub(crate) fn nested_sql(statement: &str) -> String {
    format!("N'{}'", statement.replace('\'', "''"))
}

/// One checked TOP parameter for both buffered and streamed declarations.
pub fn limit_parameter(limit: usize) -> culprit_model::Result<Vec<SqlParameter>> {
    let rows = i64::try_from(limit).map_err(|_| crate::row::invalid_data())?;
    if rows == 0 {
        return Err(crate::row::invalid_data());
    }
    Ok(vec![SqlParameter::Integer(rows)])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nested_statements_escape_each_boundary_and_leave_parameters_in_place() {
        let inner = nested_sql("SELECT N'α', @P1");
        assert_eq!(inner, "N'SELECT N''α'', @P1'");
        let outer = nested_sql(&format!("EXEC sys.sp_executesql {inner}"));
        assert_eq!(outer, "N'EXEC sys.sp_executesql N''SELECT N''''α'''', @P1'''");
        assert_eq!(nested_sql(""), "N''");
    }

    #[test]
    fn native_row_limits_are_positive_and_never_wrap() {
        assert_eq!(limit_parameter(3).unwrap(), vec![SqlParameter::Integer(3)]);
        assert!(limit_parameter(0).is_err());
        #[cfg(target_pointer_width = "64")]
        assert!(limit_parameter(usize::MAX).is_err());
    }
}
