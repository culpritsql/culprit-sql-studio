use super::*;
use culprit_model::Secret;

/// The parts of an address in one line, with the kind of its format in front.
fn read(text: &str) -> Vec<(AddressKind, String)> {
    let shown = |address: ServerAddress| {
        let ServerAddress { host, port, database, user, password, options, .. } = address;
        let password = password.as_ref().map(Secret::expose_secret);
        format!("{host} {port:?} {database:?} {user:?} {password:?} {options:?}")
    };
    FORMATS.iter().filter_map(|format| Some((format.kind, shown((format.read)(text)?.ok()?)))).collect()
}

#[test]
fn libpq_names_its_values_in_lower_case_and_npgsql_puts_semicolons_between_them() {
    let read_as = r#"db Some(5433) Some("shop") Some("app") Some("p") [("sslmode", "require")]"#.to_owned();
    for (kind, text) in [
        (AddressKind::NamedValues, "host=db port=5433 dbname=shop user=app password=p sslmode=require"),
        (AddressKind::NamedValues, "hostaddr=db port=5433 dbname=shop user=app password=p sslmode=require"),
        (AddressKind::SemicolonValues, "Host=db;Port=5433;Database=shop;Username=app;Password=p;sslmode=require"),
    ] {
        assert_eq!(read(text), [(kind, read_as.clone())], "{text}");
    }
    for text in [
        "Host=db dbname=shop",
        "host=db database=shop",
        "host=db port=x",
        "dbname=shop",
        "server=db",
        "Server=db;Database=shop",
        "db",
    ] {
        assert_eq!(read(text), [], "{text}");
    }
}

#[test]
fn an_import_sees_every_value_as_it_was_written() {
    for (text, counts) in [("host=db sslmode=require Database=shop", [3, 0]), ("Host=db;Username=app", [0, 2])] {
        let read = FORMATS.iter().map(|format| (format.values)(text).unwrap().map_or(0, |values| values.len()));
        assert!(read.eq(counts), "{text}");
    }
}
