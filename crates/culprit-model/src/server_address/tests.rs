use super::*;
use crate::Secret;

fn values(text: &str, separator: Separator) -> Result<String, Unreadable> {
    let read = named_values(text, separator)?;
    Ok(read.iter().map(|(name, value)| format!("[{name}={value}]")).collect())
}

fn read(cases: &[(&str, Option<&str>)], separator: Separator) {
    for (text, expected) in cases {
        assert_eq!(values(text, separator).ok().as_deref(), *expected, "{text}");
    }
}

#[test]
fn values_between_semicolons_keep_their_own_quotes() {
    read(
        &[
            ("", Some("")),
            (" ; Server = db ;; User Id=app ", Some("[Server=db][User Id=app]")),
            ("Password=\"a;\"\"b\";Server='it''s'", Some("[Password=a;\"b][Server=it's]")),
            ("Password=a b=c;Server=db", Some("[Password=a b=c][Server=db]")),
            ("Path=C:\\db;x_1-a=2", Some("[Path=C:\\db][x_1-a=2]")),
            ("Token=ab=cd", Some("[Token=ab=cd]")),
            ("Database=shop user=app", None),
            ("Database=shop user = app", None),
            ("Server='db' x;Port=1", None),
            ("Server='db", None),
            ("Server", None),
            ("=db", None),
            ("Ser.ver=db", None),
        ],
        Separator::Semicolon,
    );
}

#[test]
fn values_between_spaces_keep_their_own_escapes() {
    read(
        &[
            (" host=db  dbname=shop ", Some("[host=db][dbname=shop]")),
            ("password='it\\'s a;b=c' host=db", Some("[password=it's a;b=c][host=db]")),
            ("application_name=a\\ b=c host=db", Some("[application_name=a b=c][host=db]")),
            ("application_name=\"a host=db", Some("[application_name=\"a][host=db]")),
            ("host=db;user=app", None),
            ("host='db'user=app", None),
            ("host='db\\", None),
            ("host=db\\", None),
            ("user name=app", None),
        ],
        Separator::Space,
    );
}

#[test]
fn the_name_of_the_server_says_whose_address_it_is() {
    let cases = [
        ("Server=db,1444;Initial Catalog=shop;Uid=app;Pwd=p;Encrypt=yes", ServerName::Server, Some(1444)),
        ("Data Source=tcp:db;Database=shop;User Id=app;Password=p;Encrypt=yes", ServerName::Server, None),
        ("Host=db;Port=5433;Database=shop;Username=app;Password=p;Encrypt=yes", ServerName::Host, Some(5433)),
        ("Server=other;Host=db;Database=shop;User=app;Password=p;Encrypt=yes", ServerName::Host, None),
    ];
    for (text, own, port) in cases {
        let other = if own == ServerName::Host { ServerName::Server } else { ServerName::Host };
        assert!(semicolon_address(text, other).is_none(), "{text}");
        let address = semicolon_address(text, own).unwrap().unwrap();
        assert_eq!((address.host.as_str(), address.port), ("db", port), "{text}");
        assert_eq!((address.database.as_deref(), address.user.as_deref()), (Some("shop"), Some("app")), "{text}");
        assert_eq!(address.password.as_ref().map(Secret::expose_secret), Some("p"), "{text}");
        assert_eq!(address.options, [("Encrypt".to_owned(), "yes".to_owned())], "{text}");
    }
    for text in ["Database=shop", "Host=a b", "Host=a@b", "Host=db;Port=x", "Server=db,x", "Host=db;dbname=shop"] {
        for own in [ServerName::Host, ServerName::Server] {
            assert!(semicolon_address(text, own).is_none(), "{text}");
        }
    }
    assert_eq!(semicolon_values("Host=db;x=1").unwrap().unwrap().len(), 2);
    assert_eq!(semicolon_values("Host"), Some(Err(Unreadable)));
}

#[test]
fn a_host_and_its_port_are_split_at_their_own_character() {
    let split = |raw, separator| split_host_port(raw, separator).map(|(host, port)| format!("{host} {port:?}"));
    for (raw, separator, expected) in [
        (" db ", ':', Ok("db None")),
        ("db:1433", ':', Ok("db Some(1433)")),
        ("db , 1433", ',', Ok("db Some(1433)")),
        ("[::1]", ':', Ok("::1 None")),
        ("[::1]:5432", ':', Ok("::1 Some(5432)")),
        ("[::1]5432", ':', Err(HostProblem::Characters)),
        ("[::1:5432", ':', Err(HostProblem::OpenBracket)),
        ("db:65536", ':', Err(HostProblem::Port)),
    ] {
        assert_eq!(split(raw, separator), expected.map(str::to_owned), "{raw}");
    }
    for raw in ["a b", "a;b", "a@b", "a,1433", "a/b"] {
        assert_eq!(split_url_host_port(raw), Err(HostProblem::Characters), "{raw}");
    }
    assert_eq!(split_url_host_port("db:1433"), Ok(("db".into(), Some(1433))));
}
