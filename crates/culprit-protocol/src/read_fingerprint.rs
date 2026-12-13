//! Stable identity for an installed bounded read declaration.

use culprit_model::plan::digest;

/// Bind the compiled statements, resolved drivers and fixed server settings to a recipe. Group lengths and field lengths
/// are encoded independently, so changing a boundary between two inputs changes the fingerprint.
pub fn declared_read_fingerprint<'a>(
    drivers: &[(&str, &str)],
    settings: &[(&str, &str)],
    statements: impl IntoIterator<Item = &'a str>,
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

#[cfg(test)]
mod tests {
    use super::declared_read_fingerprint as fingerprint;

    #[test]
    fn driver_versions_settings_statement_order_and_field_boundaries_all_bind_the_declaration() {
        let drivers = &[("driver", "1.2.3")];
        let settings = &[("read", "only")];
        let sql = ["SELECT a", "SELECT b"];
        let expected = fingerprint(drivers, settings, sql);
        assert_eq!(expected, fingerprint(drivers, settings, sql));
        for other in [
            fingerprint(&[("driver", "1.2.4")], settings, sql),
            fingerprint(&[("driver1", ".2.3")], settings, sql),
            fingerprint(drivers, &[("read", "always")], sql),
            fingerprint(drivers, &[("rea", "donly")], sql),
            fingerprint(settings, drivers, sql),
            fingerprint(drivers, settings, ["SELECT b", "SELECT a"]),
            fingerprint(drivers, settings, ["SELECT aSELECT b"]),
            fingerprint(drivers, settings, ["SELECT a", "SELECT b", ""]),
        ] {
            assert_ne!(expected, other);
        }
    }
}
