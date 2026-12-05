mod tests {
    use culprit_pgwire::rows::Row;
    use culprit_yugabyte_knowledge::row::Columns;

    #[test]
    fn declared_columns_distinguish_missing_null_malformed_and_measured_zero() {
        let row = Row::from_fields([
            ("null".into(), None),
            ("bad".into(), Some("NaN".into())),
            ("zero".into(), Some("0".into())),
            ("empty_array".into(), Some("[]".into())),
        ]);
        let columns = Columns(&row);
        assert!(columns.finite("absent").is_err());
        assert_eq!(columns.finite("null").unwrap(), None);
        assert!(columns.finite("bad").is_err());
        assert_eq!(columns.finite("zero").unwrap(), Some(0.0));
        assert!(columns.array("absent").is_err());
        assert!(columns.array("null").is_err());
        assert!(columns.array("bad").is_err());
        assert!(columns.array("empty_array").unwrap().is_empty());
    }
}
