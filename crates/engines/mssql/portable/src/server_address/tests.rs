use super::*;
use culprit_model::Secret;

/// The parts of an address in one line, with the kind of its format in front.
fn read(text: &str) -> Vec<(AddressKind, Result<String, Unreadable>)> {
    let shown = |address: ServerAddress| {
        let ServerAddress { host, port, database, user, password, options, unread_options } = address;
        let password = password.as_ref().map(Secret::expose_secret);
        format!("{host} {port:?} {database:?} {user:?} {password:?} {options:?} {unread_options}")
    };
    let formats = FORMATS.iter();
    formats.filter_map(|format| Some((format.kind, (format.read)(text)?.map(shown)))).collect()
}

fn address(rest: &str) -> Result<String, Unreadable> {
    Ok(rest.to_owned())
}

#[test]
fn a_jdbc_url_names_the_server_first_and_everything_else_behind_it() {
    let full = "JDBC:sqlserver://db:1444;databaseName=shop;user=app;password=p;encrypt=true";
    let read_as = r#"db Some(1444) Some("shop") Some("app") Some("p") [("encrypt", "true")] 0"#;
    assert_eq!(read(full), [(AddressKind::Url, address(read_as))]);
    for text in [
        "jdbc:sqlserver:db",
        "jdbc:sqlserver://",
        "jdbc:sqlserver://;databaseName=shop",
        "jdbc:sqlserver://db#shop",
        "jdbc:sqlserver://db:x",
        "jdbc:sqlserver://db;password={a;b}",
        "jdbc:sqlserver://db;encrypt",
    ] {
        assert_eq!(read(text), [(AddressKind::Url, Err(Unreadable))], "{text}");
    }
}

#[test]
fn a_jtds_url_takes_the_database_of_its_path_and_never_a_password() {
    for (text, read_as) in [
        (
            "jdbc:jtds:sqlserver://db:1444/shop;databaseName=other;user=app;user=second;password=p;ssl=require",
            r#"db Some(1444) Some("shop") Some("app") None [("ssl", "require")] 0"#,
        ),
        ("jdbc:jtds:sqlserver://db;user=;databaseName=shop", r#"db None Some("shop") None None [] 0"#),
        ("jdbc:jtds:sqlserver://db/shop;password={a;b};ssl=x", r#"db None Some("shop") None None [] 3"#),
        ("jdbc:jtds:sqlserver://db/shop;ssl", r#"db None Some("shop") None None [] 1"#),
    ] {
        assert_eq!(read(text), [(AddressKind::ImportedUrl, address(read_as))], "{text}");
    }
    for text in ["jdbc:jtds:sqlserver:///shop", "jdbc:jtds:sqlserver://db#x", "jdbc:jtds:sqlserver://a b"] {
        assert_eq!(read(text), [(AddressKind::ImportedUrl, Err(Unreadable))], "{text}");
    }
}

#[test]
fn an_ado_text_is_read_unless_it_names_a_host() {
    let read_as = r#"db Some(1444) Some("shop") None None [] 0"#;
    assert_eq!(read("Server=tcp:db,1444;Database=shop"), [(AddressKind::SemicolonValues, address(read_as))]);
    for text in ["Host=db;Database=shop", "host=db dbname=shop", "postgres://db/shop", "db"] {
        assert_eq!(read(text), [], "{text}");
    }
}

#[test]
fn an_import_sees_every_value_as_it_was_written() {
    fn values(kind: AddressKind, text: &str) -> Reading<usize> {
        let format = FORMATS.iter().find(|format| format.kind == kind).unwrap();
        (format.values)(text).map(|read| read.map(|values| values.len()))
    }
    for (kind, scheme) in [(AddressKind::Url, "jdbc:sqlserver://"), (AddressKind::ImportedUrl, JTDS)] {
        assert_eq!(values(kind, &format!("{scheme}db;user=app;password=p;ssl=x")), Some(Ok(3)));
        assert_eq!(values(kind, &format!("{scheme}db")), Some(Ok(0)));
        assert_eq!(values(kind, &format!("{scheme}db#x;ssl=x")), Some(Err(Unreadable)));
        assert_eq!(values(kind, &format!("{scheme}db;ssl={{x}}")), Some(Err(Unreadable)));
        assert_eq!(values(kind, "Server=db"), None);
    }
    assert_eq!(values(AddressKind::SemicolonValues, "Server=db;Encrypt=yes"), Some(Ok(2)));
}
