//! Names that a client reports about itself, without the passwords that some clients put in them.

use std::{borrow::Cow, fmt, ops::Range};

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The application or the host that a client reports. The client chooses the text, and some report their whole
/// connection string. A password in it is replaced here, so no new record, ID or finding holds it.
///
/// Reading a stored record keeps the name as it is, because the record's digest covers it. What is made of the record
/// for a reader takes [`ClientName::shown`], and JSON for a reader is written that way.
///
/// A client can also choose a name of any length. A new one is cut to [`ClientName::MOST_BYTES`] and ends with `…` then,
/// because one record that is too long would cost the whole answer of the server that it came with.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[ts(type = "string")]
pub struct ClientName(String);

impl ClientName {
    /// The longest name that a record holds.
    pub const MOST_BYTES: usize = 512;

    /// Whether the name isn't longer than a record allows. Only one that was read from a stored record can be.
    pub fn fits(&self) -> bool {
        self.0.len() <= Self::MOST_BYTES
    }

    /// This name without the passwords that a stored record can still hold in it.
    pub fn shown(&self) -> Self {
        Self::from(&self.0)
    }

    /// Takes the passwords out of a name that was read from a stored record.
    pub fn hide_secrets(&mut self) {
        *self = self.shown();
    }
}

/// A record that is printed as it was stored still holds its names as they were written, so they are cleaned here.
/// Without a reader it's being stored or checked against its digest, and the name stays the same.
impl Serialize for ClientName {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if crate::advice_sql::active_presentation_disclosure().is_some() {
            without_secrets(&self.0).serialize(serializer)
        } else {
            self.0.serialize(serializer)
        }
    }
}

impl<T: AsRef<str>> From<T> for ClientName {
    fn from(name: T) -> Self {
        // A cut can take away what shows that a password stands before it, and `…` can be longer than the password. So the
        // name is cut after the passwords are out.
        let mut name = hidden(name.as_ref(), Text::Name).into_owned();
        if name.len() > Self::MOST_BYTES {
            name.truncate(name.floor_char_boundary(Self::MOST_BYTES - CUT.len_utf8()));
            name.push(CUT);
        }
        Self(name)
    }
}

impl From<ClientName> for String {
    fn from(name: ClientName) -> Self {
        name.0
    }
}

impl std::ops::Deref for ClientName {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ClientName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&without_secrets(&self.0))
    }
}

/// Stands for what is missing in a name.
const CUT: char = '…';

/// What a password or a key is called, in lower case and without `_`, `-` and spaces.
const SECRETS: [&str; 15] = [
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "secretkey",
    "token",
    "credential",
    "credentials",
    "apikey",
    "accesskey",
    "accountkey",
    "privatekey",
    "signature",
    "authorization",
];

/// Cuts the passwords out of names in place, as [`without_secrets`] does.
pub fn hide_secrets<'a>(names: impl IntoIterator<Item = &'a mut String>) {
    for name in names {
        if let Cow::Owned(shown) = without_secrets(name) {
            *name = shown;
        }
    }
}

/// `name` with `…` in place of each password or key: in an address, after `password=` and the like, and after a flag
/// such as `--password`. The rest stays, so a reader can still tell which client it is.
pub fn without_secrets(name: &str) -> Cow<'_, str> {
    hidden(name, Text::Any)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Text {
    /// A client chose it, and its server kept only so much of it.
    Name,
    Any,
}

/// The least that a server keeps of a name is 63 bytes. It cuts between two characters, so a cut name has 60 or more.
const SHORTEST_CUT_BYTES: usize = 60;

/// Whether the end of `text` can be missing.
fn may_be_cut(text: &str) -> bool {
    text.len() >= SHORTEST_CUT_BYTES || text.ends_with(CUT) || text.ends_with("...")
}

fn hidden(name: &str, kind: Text) -> Cow<'_, str> {
    if !name.contains(['@', '=', ':', '-']) {
        return Cow::Borrowed(name);
    }
    // Each search goes on after what it found and never looks back, so a long name takes no longer than its length.
    let mut secrets = Vec::new();
    find_in_addresses(name, kind, &mut secrets);
    find_assigned(name, &mut secrets);
    find_after_flags(name, &mut secrets);
    secrets.retain(|secret| !secret.is_empty());
    if secrets.is_empty() {
        return Cow::Borrowed(name);
    }
    secrets.sort_by_key(|secret| secret.start);
    let mut shown = String::with_capacity(name.len());
    let mut at = 0;
    for secret in secrets {
        if secret.start >= at {
            shown.push_str(&name[at..secret.start]);
            shown.push(CUT);
        }
        at = at.max(secret.end);
    }
    shown.push_str(&name[at..]);
    Cow::Owned(shown)
}

/// The words of `text` and where each one starts.
fn words(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let mut end = 0;
    let spaced = text.split_inclusive(char::is_whitespace).map(move |word| {
        end += word.len();
        (end - word.len(), word.trim_end())
    });
    spaced.filter(|(_, word)| !word.is_empty())
}

fn is_number(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// `scheme://user:password@host` and `user:password@host`. If a name can be cut before the `@`, nobody can tell a host from
/// the beginning of a token or of a password, so everything after `scheme://` goes. Without a scheme, `user:pass` looks like
/// any other two words with a colon and stays.
fn find_in_addresses(name: &str, kind: Text, secrets: &mut Vec<Range<usize>>) {
    let mut from = 0;
    while let Some(found) = name[from..].find("://") {
        let scheme = name[from..from + found].to_ascii_lowercase();
        // The user of a web address can be a token.
        let is_web = scheme.ends_with("http") || scheme.ends_with("https");
        let user_can_be_secret = is_web || kind == Text::Name;
        let start = from + found + "://".len();
        let rest = &name[start..];
        let until = |end: fn(char) -> bool| rest.find(end).unwrap_or(rest.len());
        let authority = &rest[..until(|c| c.is_whitespace() || matches!(c, '/' | '?' | '#'))];
        let ends_here = authority.len() == rest.len();
        // An address in brackets has colons of its own, and only a port behind it.
        let can_be_open = may_be_cut(name) && !authority.starts_with('[');
        from = start + authority.len();
        if can_be_open && ends_here && kind == Text::Name && !authority.contains('@') {
            secrets.push(start..name.len());
            break;
        }
        if let Some((user, port)) = authority.split_once(':') {
            // A password can hold a slash or a space. Only a port in this place ends the address earlier.
            let end = if is_number(port) { until(char::is_whitespace) } else { rest.len() };
            let password = start + user.len() + 1;
            match rest[..end].rfind('@').map(|at| start + at) {
                Some(at) if at >= password => {
                    secrets.push(password..at);
                    from = at;
                    continue;
                }
                _ if can_be_open && !is_number(port) && (ends_here || kind == Text::Name) => {
                    secrets.push(if user_can_be_secret { start } else { password }..name.len());
                    break;
                }
                _ => from = start + end,
            }
        }
        if let Some(at) = authority.rfind('@')
            && is_web
        {
            secrets.push(start..start + at);
        }
    }
    for (start, word) in words(name).filter(|(_, word)| !word.contains("://")) {
        if let Some((account, _)) = word.rsplit_once('@')
            && let Some((user, password)) = account.split_once(':')
            // `C:\` and `C:/` start a path.
            && !(user.len() == 1 && password.starts_with(['\\', '/']))
        {
            secrets.push(start + user.len() + 1..start + account.len());
        }
    }
}

/// `password=…`, `"password": "…"` and `Pwd = …;`.
fn find_assigned(name: &str, secrets: &mut Vec<Range<usize>>) {
    let ends = |c: char| matches!(c, ';' | '&' | '\n');
    let last_end = name.rfind(ends);
    let mut from = 0;
    while let Some(found) = name[from..].find(['=', ':']) {
        let key = &name[from..from + found];
        from += found + 1;
        if name[from..].starts_with("//") || !names_a_secret(key.trim_end_matches([' ', '"', '\''])) {
            continue;
        }
        let start = name.len() - name[from..].trim_start().len();
        let secret = quoted(name, start).unwrap_or_else(|| {
            let value = &name[start..];
            let end = if last_end.is_some_and(|last| last >= start) {
                value.find(ends)
            } else {
                let next = words(value).skip(1).find(|(_, word)| word.contains('=') || word.starts_with('-'));
                next.map(|(next, _)| value[..next].trim_end().len())
            };
            start..start + end.unwrap_or(value.len())
        });
        from = from.max(secret.end);
        secrets.push(secret);
    }
}

/// `--password …`, and `-P …` unless a port follows.
fn find_after_flags(name: &str, secrets: &mut Vec<Range<usize>>) {
    let mut from = 0;
    loop {
        let mut words = words(&name[from..]).peekable();
        let found = std::iter::from_fn(|| words.next().zip(words.peek().copied())).find(|((_, flag), (_, value))| {
            flag.starts_with('-') && names_a_secret(flag)
                || matches!(*flag, "-p" | "-P") && value.parse::<u16>().is_err()
        });
        let Some((_, (start, value))) = found else { return };
        let start = from + start;
        let secret = quoted(name, start).unwrap_or(start..start + value.len());
        from = secret.end;
        secrets.push(secret);
    }
}

/// What is between the quotes or the braces that open at `start`, up to the end when they never close.
fn quoted(name: &str, start: usize) -> Option<Range<usize>> {
    let close = match name[start..].chars().next()? {
        quote @ ('"' | '\'') => quote,
        '{' => '}',
        _ => return None,
    };
    let start = start + 1;
    let value = &name[start..];
    // A quote inside the value is doubled or escaped, so more text follows it.
    let is_last = |at: &usize| {
        let next = value[at + 1..].chars().next();
        next.is_none_or(|next| next.is_whitespace() || matches!(next, ';' | '&' | ',' | '}' | ')' | ']'))
    };
    let end = value.match_indices(close).map(|(at, _)| at).find(is_last).unwrap_or(value.len());
    Some(start..start + end)
}

/// Whether `text` ends with what a password or a key is called.
fn names_a_secret(text: &str) -> bool {
    let last_word = text.rsplit(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or_default();
    if ["pass", "auth", "sig"].iter().any(|secret| last_word.eq_ignore_ascii_case(secret)) {
        return true;
    }
    let key = text.rsplit(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | ' ')).next();
    let key: String = key.unwrap_or_default().chars().filter(char::is_ascii_alphanumeric).collect();
    let key = key.to_ascii_lowercase();
    SECRETS.iter().any(|secret| key.ends_with(secret))
}

#[cfg(test)]
mod tests {
    use super::{ClientName, without_secrets};

    #[test]
    fn a_password_in_a_name_is_replaced_and_the_rest_stays() {
        for (name, shown) in [
            ("TCP://sync:pa55@replica.example:5022", "TCP://sync:…@replica.example:5022"),
            ("postgres://reader:p/a@s@replica.example/shop", "postgres://reader:…@replica.example/shop"),
            ("postgres://reader:my pa55@replica.example", "postgres://reader:…@replica.example"),
            ("postgres://reader@shop:pa55@replica.example", "postgres://reader@shop:…@replica.example"),
            ("job for https://reader%40shop:pa55@replica.example", "job for https://reader%40shop:…@replica.example"),
            ("redis://:pa55@cache.example", "redis://:…@cache.example"),
            ("https://pa55@store.example:8443/x", "https://…@store.example:8443/x"),
            ("billing reader:pa55@replica.example", "billing reader:…@replica.example"),
            ("host=replica.example password=pa55 user=reader", "host=replica.example password=… user=reader"),
            (
                "Server=tcp:db.example,1433;User ID=reader;Pwd = pa 55;App=x",
                "Server=tcp:db.example,1433;User ID=reader;Pwd = …;App=x",
            ),
            ("Server=db.example;Pwd={pa;55};App=x", "Server=db.example;Pwd={…};App=x"),
            ("Server=db.example;Pwd='pa''55';App=x", "Server=db.example;Pwd='…';App=x"),
            (r#"{"password": "pa\"55", "app": "x"}"#, r#"{"password": "…", "app": "x"}"#),
            ("https://store.example/archive?sv=2&sig=pa55&se=3", "https://store.example/archive?sv=2&sig=…&se=3"),
            ("api_key=pa55", "api_key=…"),
            ("access-key=pa55", "access-key=…"),
            ("account key = pa55", "account key = …"),
            ("X-Api-Key: pa55", "X-Api-Key: …"),
            ("passphrase=pa55", "passphrase=…"),
            ("private_key='pa 55' x", "private_key='…' x"),
            ("DB_CREDENTIAL=pa55", "DB_CREDENTIAL=…"),
            ("db_pass=pa55", "db_pass=…"),
            ("loader --password pa55 --host db.example", "loader --password … --host db.example"),
            ("loader --api-key=pa55 --host db.example", "loader --api-key=… --host db.example"),
            ("loader --token 'pa 55' --once", "loader --token '…' --once"),
            ("sqlcmd -S db.example -P pa55", "sqlcmd -S db.example -P …"),
            ("загрузка пароль password=пароль;база=склад", "загрузка пароль password=…;база=склад"),
            ("報表 postgres://讀者:密碼🔑@資料庫/商店", "報表 postgres://讀者:…@資料庫/商店"),
        ] {
            assert_eq!(without_secrets(name), shown);
            assert_eq!(without_secrets(shown), shown, "a second pass changes nothing");
            assert_eq!(&*ClientName::from(name), shown);
        }
    }

    /// A server keeps 63 bytes of a name, 128 characters or 255. The address in it can end anywhere.
    #[test]
    fn a_password_whose_address_was_cut_is_hidden_too() {
        for limit in [63, 128, 255] {
            for (kept, secret) in [
                ("postgres://reader:pa55wo", "reader:pa55wo"),
                ("mysql://reader:55", "reader:55"),
                ("postgres://reader:", "reader:"),
                ("https://token-of-som", "token-of-som"),
                ("amqp://reader:pa/5 5w", "reader:pa/5 5w"),
                ("https://token:pa/55w", "token:pa/55w"),
                ("a:one@host https://tok", "tok"),
            ] {
                let name = format!("{}{kept}", "report ".repeat(40).split_at(limit - kept.len()).0);
                assert_eq!(name.len(), limit);
                let shown = ClientName::from(&name);
                let expected = name.strip_suffix(secret).unwrap().replace("a:one@", "a:…@");
                assert_eq!(shown.strip_suffix('…'), Some(expected.as_str()), "{limit}");
                assert_eq!(shown.shown(), shown, "a second pass changes nothing");
            }
        }
        // Names in other letters are cut a little earlier, between two characters.
        let name = format!("{}://a:ф", "報".repeat(18));
        assert_eq!(name.len(), 61);
        assert!(!ClientName::from(name).contains('ф'));
        for name in ["postgres://reader:pa55…", "postgres://reader:pa55...", "postgres://rea…"] {
            assert_eq!(&*ClientName::from(name), "postgres://…", "it says itself that it's cut");
        }
    }

    #[test]
    fn a_port_stays_where_nothing_can_be_missing() {
        for whole in [
            "http://host.example:5432",
            "billing for tcp://host.example:5432",
            "scheme://host:name",
            "reports of https://host.example",
        ] {
            assert_eq!(&*ClientName::from(whole), whole);
        }
        let long = "x".repeat(60);
        for name in [
            "http://host.example:5432/orders",
            "http://host.example/orders",
            "http://host.example:5432 is slow",
            "tcp://[::1]:5432",
            "https://…@host.example",
        ] {
            let name = format!("{long} {name}");
            assert_eq!(*ClientName::from(&name), *name);
        }
        // The addresses of servers are no names that a client chose, and nobody cuts them.
        let endpoint = format!("TCP://{long}.example:5022");
        assert_eq!(without_secrets(&endpoint), endpoint);
        assert_eq!(without_secrets(&format!("postgres://{long}:pa55")), format!("postgres://{long}:…"));
    }

    #[test]
    fn a_plain_name_stays_as_it_is() {
        for name in [
            "'reader'@'%'",
            "'reader'@'::1'",
            "reader@shop.example",
            "postgres://reader@replica.example/shop",
            "svc_token_reader",
            "password_resets",
            "app=billing",
            "bypass=1",
            "app-billing 7:30",
            "TCP://replica.example:5022",
            "https://store.example:8443/orders/2026",
            "tcp://[::1]:5432",
            r"C:\jobs\reader@shop",
            "/var/lib/data:/secret",
            "mysql -h db.example -P 3306",
            "SQLAgent - TSQL JobStep (Job 0x0123 : Step 1)",
            "Größe: Übersicht",
            "報表@商店",
            "",
        ] {
            assert_eq!(without_secrets(name), name);
        }
    }

    const PIECES: [&str; 12] = ["pwd", "=", ":", "@", "://", " ", ";", "'", "-p", "\u{202e}\0", "ключ", "🔑"];

    #[test]
    fn no_name_is_cut_inside_a_character() {
        for number in 0..PIECES.len().pow(5) {
            let piece = |place: u32| PIECES[number / PIECES.len().pow(place) % PIECES.len()];
            let name: String = (0..5).map(piece).collect();
            let shown = without_secrets(&name);
            let kept: String = shown.split('…').collect();
            assert!(kept.len() <= name.len() && shown.split('…').all(|part| name.contains(part)), "{name:?}");
        }
    }

    #[test]
    fn a_name_that_is_longer_than_a_record_allows_is_cut_between_two_characters_and_says_so() {
        for (name, characters) in [("a".repeat(512), 512), ("ф".repeat(256), 256), ("報".repeat(170), 170)] {
            let kept = ClientName::from(&name);
            assert_eq!((&*kept, kept.chars().count()), (&*name, characters), "it fits");
        }
        for name in ["a".repeat(513), "ф".repeat(255) + "xyz", "報".repeat(255), "🔑".repeat(255)] {
            let kept = ClientName::from(&name);
            let beginning = kept.strip_suffix('…').expect("it says that it's cut");
            assert!(kept.fits() && kept.len() > ClientName::MOST_BYTES - 4, "{} bytes", kept.len());
            assert!(name.starts_with(beginning));
            assert_eq!(kept.shown(), kept, "a second pass changes nothing");
        }
    }

    #[test]
    fn a_name_that_grows_when_its_passwords_are_taken_out_still_fits() {
        let name = "-p a ".repeat(100);
        assert!(name.len() <= ClientName::MOST_BYTES && without_secrets(&name).len() > ClientName::MOST_BYTES);
        let kept = ClientName::from(&name);
        assert!(kept.fits() && !kept.contains('a'));
        // The password is out before the cut, also if the cut falls into it or takes away the address behind it.
        let address = format!("{}postgres://reader:{}@replica.example", "x".repeat(480), "pa55".repeat(20));
        assert!(!ClientName::from(address).contains("pa55"));
    }

    /// Work that grew with the square of the length would take minutes here.
    #[test]
    fn a_very_long_name_is_read_once() {
        let started = std::time::Instant::now();
        let pairs = PIECES.iter().flat_map(|first| PIECES.map(|second| [first, second].concat()));
        let secrets = ["pwd= a= ", "pwd='a", "-p a ", "a:b@ ", "a://b:c ", "a://b:c@d", "https://a@b "];
        for piece in pairs.chain(secrets.map(str::to_owned)) {
            std::hint::black_box(without_secrets(&piece.repeat(50_000)));
            assert!(started.elapsed().as_secs() < 60, "{piece:?} took too long");
        }
    }

    #[test]
    fn a_stored_name_is_read_as_it_was_written() {
        let stored: ClientName = serde_json::from_str("\"password=pa55\"").unwrap();
        assert_eq!(&*stored, "password=pa55");
        let mut shared = stored;
        shared.hide_secrets();
        assert_eq!(&*shared, "password=…");
    }

    #[test]
    fn display_and_reader_json_hide_stored_secrets_while_store_json_keeps_them() {
        let raw_json = "\"host=db password=pa55word\"";
        let name: ClientName = serde_json::from_str(raw_json).unwrap();
        assert_eq!(&*name, "host=db password=pa55word");

        let displayed = format!("{name}");
        assert_eq!(displayed, "host=db password=…");
        assert!(!displayed.contains("pa55word"));
        assert_eq!(name.to_string(), "host=db password=…");

        let reader_json = crate::advice_sql::for_any_reader(|| serde_json::to_string(&name).unwrap());
        assert_eq!(reader_json, "\"host=db password=…\"");
        assert!(!reader_json.contains("pa55word"));

        let store_json = crate::advice_sql::for_the_store(|| serde_json::to_string(&name).unwrap());
        assert_eq!(store_json, raw_json);
        let nested_store_json = crate::advice_sql::for_any_reader(|| {
            crate::advice_sql::for_the_store(|| serde_json::to_string(&name).unwrap())
        });
        assert_eq!(nested_store_json, raw_json);
    }
}
