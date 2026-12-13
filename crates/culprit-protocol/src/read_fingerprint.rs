//! Stable identity for an installed bounded read declaration.

use culprit_model::plan::digest;

/// Bind the compiled statements, resolved drivers and fixed server settings to a recipe. Group lengths and field lengths
/// are encoded independently, so changing a boundary between two inputs changes the fingerprint.
pub fn declared_read_fingerprint(
    drivers: &[(&str, &str)],
    settings: &[(&str, &str)],
    statements: impl IntoIterator<Item = &'static str>,
) -> String {
    let mut bytes = b"culprit-declared-read-v2".to_vec();
    for pairs in [drivers, settings] {
        bytes.extend_from_slice(&(pairs.len() as u64).to_be_bytes());
        for (name, value) in pairs {
            append_fingerprint_field(&mut bytes, name);
            append_fingerprint_field(&mut bytes, value);
        }
    }
    for statement in statements {
        append_fingerprint_field(&mut bytes, statement);
    }
    digest(&bytes)
}

fn append_fingerprint_field(bytes: &mut Vec<u8>, field: &str) {
    bytes.extend_from_slice(&(field.len() as u64).to_be_bytes());
    bytes.extend_from_slice(field.as_bytes());
}
