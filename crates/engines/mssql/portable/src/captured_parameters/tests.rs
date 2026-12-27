use super::*;

fn parts(text: &str, compiled: Option<&str>) -> (Option<String>, String, String) {
    let StatementParameters { declaration, statement, values } = read(text, compiled, &crate::GRAMMAR);
    let values = values.iter().map(|(name, value)| format!("[{name}={value}]")).collect();
    (declaration.map(str::to_owned), statement.to_owned(), values)
}

#[test]
fn a_declaration_is_taken_off_the_statement_only_if_it_is_complete() {
    for (text, declaration, statement) in [
        ("(@p1 int, @p2 decimal(6,3)) SELECT @p1", Some("@p1 int, @p2 decimal(6,3)"), "SELECT @p1"),
        (" (@p1 [odd)name]) SELECT 1", Some("@p1 [odd)name]"), "SELECT 1"),
        ("(@p1 int)", None, "(@p1 int)"),
        ("(@p1 int SELECT 1", None, "(@p1 int SELECT 1"),
        ("(SELECT 1) UNION SELECT 2", None, "(SELECT 1) UNION SELECT 2"),
        ("SELECT @p1", None, "SELECT @p1"),
    ] {
        let expected = (declaration.map(str::to_owned), statement.to_owned(), String::new());
        assert_eq!(parts(text, None), expected, "{text}");
    }
}

#[test]
fn only_a_complete_literal_is_the_value_of_a_parameter() {
    for (compiled, values) in [
        ("@P1=(42),@p2=N'ten,ant',@p3=NULL", "[@p1=42][@p2=N'ten,ant'][@p3=NULL]"),
        ("@p1=(-1.5), @p2 = +2", "[@p1=-1.5][@p2=+2]"),
        ("@p1='it''s'", "[@p1='it''s']"),
        ("@p1=(1); SELECT 3", ""),
        ("@p1=N'not closed", ""),
        ("@p1=1 -- comment", ""),
        ("@p1=(SELECT 3)", ""),
        ("@p1=-'x'", ""),
        ("@p1", ""),
    ] {
        assert_eq!(parts("SELECT 1", Some(compiled)).2, values, "{compiled}");
    }
}
