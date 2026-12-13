//! Bound input values used by SQL Server read declarations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SqlParameter {
    Binary8([u8; 8]),
    Integer(i64),
    Text(String),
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
    fn native_row_limits_are_positive_and_never_wrap() {
        assert_eq!(limit_parameter(3).unwrap(), vec![SqlParameter::Integer(3)]);
        assert!(limit_parameter(0).is_err());
        #[cfg(target_pointer_width = "64")]
        assert!(limit_parameter(usize::MAX).is_err());
    }
}
