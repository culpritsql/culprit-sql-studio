//! Shared probes for the actual CLI, MCP, collector and workspace output paths. The markers are ASCII so every
//! six-byte window is also a six-character window, even after the engine folds an identifier.

pub const VALUE: &str = "ZzqVal9mX4qR";
pub const HEX: &str = "F00DCAFEBABE1234";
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
pub const TAG: &str = "Zzq7PTag6dLx";

pub fn planted_sql() -> String {
    format!(
        "SELECT {COLUMN} FROM {SERVER}.{LEAD}.{SCHEMA}.{TABLE} WHERE {COLUMN} = '{VALUE}' \
         AND n = N'{VALUE}' AND e = E'{VALUE}' AND d = ${TAG}${VALUE}${TAG}$ \
         AND h = 0x{HEX} /* {VALUE} */ -- {VALUE}\n# {VALUE}\nAND u = 'é{VALUE}' AND open = '{VALUE}"
    )
}

pub fn window<'a>(output: &str, marker: &'a str) -> Option<&'a str> {
    (6..=marker.len()).map(|end| &marker[end - 6..end]).find(|part| output.contains(part))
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

pub fn violation(output: &str) -> Option<String> {
    let folded = output.to_ascii_lowercase();
    for marker in [VALUE, HEX, DATABASE, LEAD, SERVER, LOGIN, TENANT, HOST, TAG, SOURCE, COLLECTOR] {
        if let Some(part) = window(&folded, &marker.to_ascii_lowercase()) {
            return Some(format!("private marker {marker} at {part}"));
        }
    }
    [COLUMN, TABLE, SCHEMA].into_iter().find_map(|name| cut_name(&folded, name))
}
