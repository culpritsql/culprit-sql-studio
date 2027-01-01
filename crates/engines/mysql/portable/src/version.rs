//! MySQL and MariaDB report a native release, optional compatibility prefix and build suffix.
use culprit_model::ProductDescriptor;

use crate::{MARIADB_PRODUCT, PRIMARY_PRODUCT};

const COMPATIBILITY_PREFIX: &str = "5.5.5-";

/// Databases of other makers that speak MySQL's protocol. Each writes its name behind the numbers of the MySQL that it is
/// like, such as `8.0.11-TiDB-v7.5.0`, `8.0.30-Vitess`, `5.7.25-OceanBase-v4.1.0.0` or `8.0.30-MatrixOne-v2.0.0`.
const OTHER_PRODUCTS: [&str; 4] = ["tidb", "vitess", "oceanbase", "matrixone"];

/// A version text, taken apart.
struct Version<'a> {
    /// Without the prefix for old clients.
    text: &'a str,
    numbers: [u32; 3],
    /// Who built it, and for whom, with the `-` or the `+` in front. It says nothing about the release.
    build: &'a str,
}

impl<'a> Version<'a> {
    /// `None` if the product doesn't write its version like this.
    fn read(product: &ProductDescriptor, raw: &'a str) -> Option<Self> {
        let text = if product.id == MARIADB_PRODUCT.id {
            let text = raw.strip_prefix(COMPATIBILITY_PREFIX).unwrap_or(raw);
            let (_, behind) = text.split_once("-MariaDB")?;
            (behind.is_empty() || behind.starts_with('-')).then_some(text)?
        } else if product.id == PRIMARY_PRODUCT.id && !raw.to_ascii_lowercase().contains("mariadb") {
            raw
        } else {
            return None;
        };
        let (numbers, build) = text.split_at(text.find(['-', '+']).unwrap_or(text.len()));
        let numbers: Vec<_> = numbers.split('.').map(canonical_number).collect::<Option<_>>()?;
        let numbers: [u32; 3] = numbers.try_into().ok()?;
        (numbers[0] > 0).then_some(Self { text, numbers, build })
    }
}

fn canonical_number(value: &str) -> Option<u32> {
    let number = value.parse::<u32>().ok()?;
    (number.to_string() == value).then_some(number)
}

/// The numbers of the release: `[8, 0, 36]` for Percona's `8.0.36-28` as for Oracle's `8.0.36-commercial`. `None` for a
/// product of another maker, because its numbers are only those of the MySQL that it is like.
pub fn release_numbers(product: &ProductDescriptor, raw: &str) -> Option<[u32; 3]> {
    let version = Version::read(product, raw)?;
    let build = version.build.to_ascii_lowercase();
    (!OTHER_PRODUCTS.iter().any(|other| build.contains(other))).then_some(version.numbers)
}

/// Keep the native build in retained metadata. A different product cannot supply this settings format.
pub fn normalized<'a>(product: &ProductDescriptor, raw: &'a str) -> Option<&'a str> {
    let version = Version::read(product, raw)?;
    // The packages of mariadb.org repeat their own version, with its epoch: `10.5.5-MariaDB-1:10.5.5+maria~bionic`.
    let is_plain = |byte: u8| byte.is_ascii_alphanumeric() || b".-_+~:".contains(&byte);
    let is_whole = !version.build.ends_with(['-', '+']) && version.build.bytes().all(is_plain);
    is_whole.then_some(version.text)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// As the makers write them in their documentation, their packages or their source.
    #[test]
    fn what_a_builder_adds_to_a_version_changes_nothing_about_the_release() {
        let numbers = [
            (&PRIMARY_PRODUCT, "8.4.13", [8, 4, 13]),
            (&PRIMARY_PRODUCT, "8.4.13-standard", [8, 4, 13]),
            (&PRIMARY_PRODUCT, "8.0.36-commercial", [8, 0, 36]),
            (&PRIMARY_PRODUCT, "8.4.0-u2-cloud", [8, 4, 0]),
            (&PRIMARY_PRODUCT, "8.0.36-28", [8, 0, 36]),
            (&PRIMARY_PRODUCT, "8.4.5-5.1", [8, 4, 5]),
            (&PRIMARY_PRODUCT, "8.0.46-0ubuntu0.24.04.3", [8, 0, 46]),
            (&MARIADB_PRODUCT, "10.4.7-MariaDB", [10, 4, 7]),
            (&MARIADB_PRODUCT, "5.5.5-10.11.6-MariaDB-log", [10, 11, 6]),
            (&MARIADB_PRODUCT, "10.11.13-MariaDB-0ubuntu0.24.04.1", [10, 11, 13]),
            (&MARIADB_PRODUCT, "10.11.18-MariaDB-0+deb12u1", [10, 11, 18]),
            (&MARIADB_PRODUCT, "10.5.5-MariaDB-1:10.5.5+maria~bionic", [10, 5, 5]),
            (&MARIADB_PRODUCT, "10.6.7-3-MariaDB-enterprise-log", [10, 6, 7]),
            // No maker says that it writes these, and they are read all the same.
            (&PRIMARY_PRODUCT, "8.0.39-azure", [8, 0, 39]),
            (&PRIMARY_PRODUCT, "8.0.31-google", [8, 0, 31]),
            (&PRIMARY_PRODUCT, "8.4.3+build.7", [8, 4, 3]),
        ];
        for (product, raw, expected) in numbers {
            assert_eq!(release_numbers(product, raw), Some(expected), "{raw}");
            assert_eq!(normalized(product, raw), Some(raw.trim_start_matches(COMPATIBILITY_PREFIX)), "{raw}");
        }
    }

    #[test]
    fn a_database_of_another_maker_has_only_the_numbers_of_the_mysql_that_it_is_like() {
        for other in [
            "8.0.11-TiDB-v7.5.0",
            "8.0.30-Vitess",
            "8.0.30-vitess",
            "8.4.6-Vitess",
            "5.7.25-OceanBase-v4.1.0.0",
            "8.0.30-OceanBase_CE-v4.3.5.0",
            "8.0.30-MatrixOne-v2.0.0",
        ] {
            assert_eq!(release_numbers(&PRIMARY_PRODUCT, other), None, "{other}");
        }
    }

    #[test]
    fn a_text_without_three_numbers_is_no_release() {
        for raw in ["", "8.4", "8.4.1.2", "8.04.1", "0.1.2", "8.4.x", "-8.4.1", "8.4.1 (build 7)", "11.8.9-MariaDB"] {
            assert_eq!(release_numbers(&PRIMARY_PRODUCT, raw), None, "{raw}");
        }
        for raw in ["11.8.9", "11.8-MariaDB", "11.8.9-MariaDBx", "5.5.5-8.4.1"] {
            assert_eq!(release_numbers(&MARIADB_PRODUCT, raw), None, "{raw}");
        }
        for unfinished in ["8.4.1-", "8.4.1-it's"] {
            assert_eq!(normalized(&PRIMARY_PRODUCT, unfinished), None, "{unfinished}");
        }
    }
}
