//! MySQL and MariaDB report a native release, optional compatibility prefix and build suffix.
use culprit_model::ProductDescriptor;

use crate::{MARIADB_PRODUCT, PRIMARY_PRODUCT};

const COMPATIBILITY_PREFIX: &str = "5.5.5-";

/// Keep the native build in retained metadata. A different product cannot supply this settings format.
pub fn normalized<'a>(product: &ProductDescriptor, raw: &'a str) -> Option<&'a str> {
    fn canonical_number(value: &str) -> Option<u32> {
        let number = value.parse::<u32>().ok()?;
        (number.to_string() == value).then_some(number)
    }
    fn numeric_triplet(value: &str) -> Option<[u32; 3]> {
        let parts = value.split('.').collect::<Vec<_>>();
        if parts.len() != 3 {
            return None;
        }
        let version = [canonical_number(parts[0])?, canonical_number(parts[1])?, canonical_number(parts[2])?];
        (version[0] > 0).then_some(version)
    }
    fn build_suffix(value: &str) -> bool {
        !value.is_empty()
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b'+' | b'~'))
    }
    if product.id == MARIADB_PRODUCT.id {
        let version = raw.strip_prefix(COMPATIBILITY_PREFIX).unwrap_or(raw);
        let (numeric, suffix) = version.split_once("-MariaDB")?;
        numeric_triplet(numeric)?;
        if !suffix.is_empty() && (!suffix.starts_with('-') || !build_suffix(&suffix[1..])) {
            return None;
        }
        Some(version)
    } else if product.id == PRIMARY_PRODUCT.id && !raw.to_ascii_lowercase().contains("mariadb") {
        let (numeric, suffix) = raw.split_once('-').map_or((raw, None), |(numeric, suffix)| (numeric, Some(suffix)));
        if suffix.is_some_and(|suffix| !build_suffix(suffix)) {
            return None;
        }
        numeric_triplet(numeric)?;
        Some(raw)
    } else {
        None
    }
}

/// A compatibility prefix may only promote a version when followed by a verified MariaDB release.
/// Short unprefixed versions remain usable for advice, even when insufficient for retained settings.
pub(crate) fn release<'a>(product: &ProductDescriptor, raw: &'a str) -> &'a str {
    if raw.starts_with(COMPATIBILITY_PREFIX) { normalized(product, raw).unwrap_or(raw) } else { raw }
}

pub fn product_label(product: &ProductDescriptor, version: &str) -> String {
    let version = release(product, version);
    let short = version.split_once('-').map_or(version, |(release, _)| release);
    format!("{} {short}", product.label)
}
