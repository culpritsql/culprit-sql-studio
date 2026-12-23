//! Shared probes for the actual CLI, MCP, collector and workspace output paths. A shared copy hides the values of the
//! user's tables and shows every name, since a reader needs the names to find what is at fault.
//!
//! The markers are ASCII so every six-byte window is also a six-character window, even after the engine folds an
//! identifier.

/// Values from a table or a statement, which no shared output may hold.
pub const VALUE: &str = "ZzqVal9mX4qR";
pub const HEX: &str = "F00DCAFEBABE1234";
pub const TAG: &str = "Zzq7PTag6dLx";
/// A password that a client reports as part of its own name.
pub const PASSWORD: &str = "ZzqPw5hT2kWd";

/// Names, which every shared output that has them shows.
pub const DATABASE: &str = "QqDbName7kLp2";
pub const LEAD: &str = "QqLeadQual8n";
pub const SERVER: &str = "QqSrvQual3mT";
pub const LOGIN: &str = "QqLogin4nBx8";
pub const TENANT: &str = "QqTenant5cVy";
pub const HOST: &str = "qqhost6dwz2.zzq";
pub const SOURCE: &str = "QqSrxN4a7YpL";
pub const COLLECTOR: &str = "QqCltr8mN6rP";
pub const COLUMN: &str = "zzqcolaa91qw";
pub const TABLE: &str = "zzqtblbb82er";
pub const SCHEMA: &str = "zzqschcc73ty";
pub const APPLICATION: &str = "QqAppl9sKw3t";
pub const SESSION: &str = "7713406";
/// A node's ID and a role's number, as a statement source names them.
pub const NODE: &str = "9e7c41d05ab2f3868bd1c06e4f27a935";
pub const ROLE: &str = "3987654321";

/// What an application reports that gives its whole connection string as its name, and what a reader sees of it.
pub fn reported_client() -> String {
    format!("Server=tcp:zz;App={APPLICATION};Pwd={PASSWORD}")
}
/// That name as a record has it that was stored before a client's name was cleaned as it is read.
#[allow(dead_code, reason = "Not every package that shares this file uses it")]
pub fn stored_client() -> culprit_model::ClientName {
    serde_json::from_value(reported_client().into()).unwrap()
}
#[allow(dead_code, reason = "Not every package that shares this file uses it")]
pub const SHOWN_CLIENT: &str = "Server=tcp:zz;App=QqAppl9sKw3t;Pwd=…";

pub fn planted_sql() -> String {
    format!(
        "SELECT {COLUMN} FROM {SERVER}.{LEAD}.{SCHEMA}.{TABLE} WHERE {COLUMN} = '{VALUE}' \
         AND n = N'{VALUE}' AND e = E'{VALUE}' AND d = ${TAG}${VALUE}${TAG}$ \
         AND h = 0x{HEX} /* {VALUE} */ -- {VALUE}\n# {VALUE}\nAND u = 'é{VALUE}' AND open = '{VALUE}"
    )
}

pub fn window<'a>(output: &str, marker: &'a str) -> Option<&'a str> {
    window_of(output, marker, 6)
}

fn window_of<'a>(output: &str, marker: &'a str, length: usize) -> Option<&'a str> {
    (length..=marker.len()).map(|end| &marker[end - length..end]).find(|part| output.contains(part))
}

/// Random IDs (32 characters) and SHA-256 digests (64) are hex as well, so six characters of the hex marker turn up in
/// one of them by chance. Twelve don't, so a word shaped exactly like an ID or a digest needs that many.
fn hex_window<'a>(folded: &str, marker: &'a str) -> Option<&'a str> {
    folded.split(|c: char| !c.is_ascii_alphanumeric()).find_map(|word| {
        let random = matches!(word.len(), 32 | 64) && word.bytes().all(|byte| byte.is_ascii_hexdigit());
        window_of(word, marker, if random { 12 } else { 6 })
    })
}

/// Strip only complete, separately delimited names. Removing a marker unconditionally would hide a name joined
/// to the preceding identifier, as well as a cut name in the same document as a complete one.
fn cut_name(output: &str, name: &str) -> Option<String> {
    let identifier = |c: char| c.is_alphanumeric() || c == '_';
    let mut rest = output;
    for (at, _) in output.match_indices(name) {
        let before = &output[..at];
        let after = &output[at + name.len()..];
        if before.ends_with(identifier) || after.starts_with(identifier) {
            return Some(format!("joined identifier {name}"));
        }
        let preceding = &rest[..rest.len() - after.len() - name.len()];
        if let Some(part) = window(preceding, name) {
            return Some(format!("cut identifier {name} at {part}"));
        }
        rest = after;
    }
    window(rest, name).map(|part| format!("cut identifier {name} at {part}"))
}

/// The value that `output` leaks, or a name that is cut or joined to another one.
pub fn violation(output: &str) -> Option<String> {
    let folded = output.to_ascii_lowercase();
    if let Some(part) = hex_window(&folded, &HEX.to_ascii_lowercase()) {
        return Some(format!("private marker {HEX} at {part}"));
    }
    for marker in [VALUE, TAG, PASSWORD] {
        if let Some(part) = window(&folded, &marker.to_ascii_lowercase()) {
            return Some(format!("private marker {marker} at {part}"));
        }
    }
    [COLUMN, TABLE, SCHEMA].into_iter().find_map(|name| cut_name(&folded, name))
}

/// The names that `output` should show and doesn't.
#[allow(dead_code, reason = "Not every package that shares this file uses it")]
pub fn hidden_names(output: &str, names: &[&'static str]) -> Vec<&'static str> {
    names.iter().copied().filter(|name| !output.contains(name)).collect()
}
