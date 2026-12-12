//! SQL Server connection redirect policy (Azure SQL cloud suffix containment and read-only AG routing).

use std::net::{IpAddr, Ipv6Addr};

/// Declared Azure SQL / Synapse / Fabric host suffixes that may receive Entra tokens and
/// same-suffix TDS gateway redirects.
pub const CLOUD_HOST_SUFFIXES: &[&str] = &[
    ".database.windows.net",
    ".database.usgovcloudapi.net",
    ".database.chinacloudapi.cn",
    ".sql.azuresynapse.net",
    ".datawarehouse.fabric.microsoft.com",
];

/// Declared option spellings for SQL Server `applicationIntent`.
pub const APPLICATION_INTENT_OPTION: &str = "applicationIntent";
pub const APPLICATION_INTENT_ALIASES: &[&str] = &["applicationIntent", "application intent"];

/// Outcome of evaluating a SQL Server TDS `ENVCHANGE Routing` target against the origin route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedirectDecision {
    Allowed,
    InvalidPort,
    InvalidTarget,
    CloudOutsideOrigin,
    RequiresReadOnlyIntent,
}

/// Returns `true` only when at least one declared `applicationIntent` option is present
/// and every present occurrence has the exact case-insensitive value `ReadOnly`.
pub fn has_readonly_intent(options: &[(&str, &str)]) -> bool {
    let mut saw_intent = false;
    for (key, value) in options {
        if APPLICATION_INTENT_ALIASES.iter().any(|alias| key.eq_ignore_ascii_case(alias)) {
            if !value.eq_ignore_ascii_case("readonly") {
                return false;
            }
            saw_intent = true;
        }
    }
    saw_intent
}

/// Match a hostname against `CLOUD_HOST_SUFFIXES` on strict DNS label boundaries.
pub fn matched_cloud_suffix(host: &str) -> Option<&'static str> {
    if host.is_empty() || host.len() > 253 || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let bare = host.strip_suffix('.').unwrap_or(host);
    if bare.is_empty() || bare.ends_with('.') || bare.starts_with('.') {
        return None;
    }
    let lower = bare.to_ascii_lowercase();
    CLOUD_HOST_SUFFIXES.iter().copied().find(|suffix| {
        lower.strip_suffix(suffix).is_some_and(|prefix| {
            !prefix.is_empty()
                && prefix.split('.').all(|label| {
                    !label.is_empty()
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                })
        })
    })
}

fn is_forbidden_v4(v4: std::net::Ipv4Addr) -> bool {
    v4.is_loopback() || v4.is_link_local() || v4.octets()[0] == 0
}

fn is_non_canonical_numeric_ip(host: &str) -> bool {
    let bare = host.strip_suffix('.').unwrap_or(host);
    !bare.is_empty()
        && bare.split('.').all(|label| {
            !label.is_empty()
                && (label.bytes().all(|b| b.is_ascii_digit())
                    || label
                        .strip_prefix("0x")
                        .or_else(|| label.strip_prefix("0X"))
                        .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())))
        })
}

fn is_forbidden_redirect_host(normalized: &str) -> bool {
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => is_forbidden_v4(v4),
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                    || v6.to_ipv4_mapped().is_some_and(is_forbidden_v4)
                    || v6.to_ipv4().is_some_and(is_forbidden_v4)
            }
        };
    }
    if is_non_canonical_numeric_ip(normalized) {
        return true;
    }
    let lower = normalized.to_ascii_lowercase();
    lower == "localhost" || lower.ends_with(".localhost")
}

/// Normalize a SQL Server redirect target host once: reject empty/oversized/control/whitespace/trailing-dot
/// spellings, strip a single balanced `[...]` around a valid IPv6 literal, and reject forbidden redirect
/// addresses (loopback, link-local, unspecified, IPv4-mapped/compatible IPv6, non-canonical numeric IPv4,
/// `localhost`, `*.localhost`).
pub fn normalize_redirect_target_host(host: &str) -> Option<&str> {
    if host.is_empty() || host.len() > 253 || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    if host.ends_with('.') || host.starts_with('.') {
        return None;
    }
    let normalized = if let Some(bracketed) = host.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
        if bracketed.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        bracketed
    } else if host.contains(['[', ']']) {
        return None;
    } else if host.parse::<IpAddr>().is_ok()
        || host.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        })
    {
        host
    } else {
        return None;
    };
    if is_forbidden_redirect_host(normalized) {
        return None;
    }
    Some(normalized)
}

/// Evaluate whether a SQL Server redirect from `origin_host` to `(target_host, target_port)` is admitted.
///
/// Rule:
/// - `target_port` must be non-zero and `target_host` syntactically valid, non-trailing-dot, and not a forbidden
///   redirect address (loopback, link-local, unspecified, IPv4-mapped/compatible IPv6, non-canonical numeric IPv4,
///   `localhost`, `*.localhost`).
/// - When `origin_host` matches a declared cloud suffix, `target_host` must match the exact same suffix
///   (even if read-only intent was requested).
/// - Otherwise (non-cloud / on-premises origin), a redirect is admitted only when read-only intent was requested.
pub fn evaluate_redirect_with_intent(
    origin_host: &str,
    target_host: &str,
    target_port: u16,
    read_only_intent: bool,
) -> RedirectDecision {
    if target_port == 0 {
        return RedirectDecision::InvalidPort;
    }
    let Some(normalized) = normalize_redirect_target_host(target_host) else {
        return RedirectDecision::InvalidTarget;
    };
    if let Some(origin_suffix) = matched_cloud_suffix(origin_host) {
        if matched_cloud_suffix(normalized) == Some(origin_suffix) {
            RedirectDecision::Allowed
        } else {
            RedirectDecision::CloudOutsideOrigin
        }
    } else if read_only_intent {
        RedirectDecision::Allowed
    } else {
        RedirectDecision::RequiresReadOnlyIntent
    }
}

/// Evaluate a SQL Server redirect using raw connection options to determine read-only intent.
pub fn evaluate_redirect(
    origin_host: &str,
    target_host: &str,
    target_port: u16,
    options: &[(&str, &str)],
) -> RedirectDecision {
    evaluate_redirect_with_intent(origin_host, target_host, target_port, has_readonly_intent(options))
}

/// Profile callback used by generic transports (such as SSH forwarding) to check whether SQL Server admits a redirect.
pub fn allows_redirect_target(
    origin_host: &str,
    target_host: &str,
    target_port: u16,
    options: &[(&str, &str)],
) -> bool {
    matches!(evaluate_redirect(origin_host, target_host, target_port, options), RedirectDecision::Allowed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloud_suffix_matching_enforces_label_boundaries_and_same_cloud() {
        assert_eq!(matched_cloud_suffix("shop.database.windows.net"), Some(".database.windows.net"));
        assert_eq!(
            matched_cloud_suffix("tr5.westeurope1-a.worker.database.windows.net"),
            Some(".database.windows.net")
        );
        assert_eq!(matched_cloud_suffix("SHOP.DATABASE.WINDOWS.NET."), Some(".database.windows.net"));
        assert_eq!(matched_cloud_suffix("shop.database.usgovcloudapi.net"), Some(".database.usgovcloudapi.net"));

        for rejected in [
            "",
            "database.windows.net",
            ".database.windows.net",
            "evildatabase.windows.net",
            "database.windows.net.evil.example",
            "shop..database.windows.net",
            "shop.database.windows.net..",
            "-bad.database.windows.net",
            "bad-.database.windows.net",
            " shop.database.windows.net",
            "shop.database.windows.net\n",
        ] {
            assert_eq!(matched_cloud_suffix(rejected), None, "must reject {rejected:?}");
        }
    }

    #[test]
    fn readonly_intent_requires_exact_readonly_value_on_declared_option() {
        assert!(has_readonly_intent(&[("applicationIntent", "ReadOnly")]));
        assert!(has_readonly_intent(&[("APPLICATIONINTENT", "readonly")]));
        assert!(has_readonly_intent(&[("application intent", "ReadOnly")]));
        assert!(has_readonly_intent(&[("applicationIntent", "ReadOnly"), ("application intent", "readonly")]));

        assert!(!has_readonly_intent(&[]));
        assert!(!has_readonly_intent(&[("applicationIntent", "ReadWrite")]));
        assert!(!has_readonly_intent(&[("applicationIntent", "ReadOnly ")]));
        assert!(!has_readonly_intent(&[("applicationIntent", "ReadOnly"), ("application intent", "ReadWrite")]));
        assert!(!has_readonly_intent(&[("intent", "ReadOnly")]));
    }

    #[test]
    fn evaluate_redirect_enforces_port_cloud_suffix_and_readonly_rules() {
        assert_eq!(
            evaluate_redirect("shop.database.windows.net", "worker.database.windows.net", 11001, &[]),
            RedirectDecision::Allowed
        );
        assert_eq!(
            evaluate_redirect("shop.database.windows.net", "worker.database.windows.net", 0, &[]),
            RedirectDecision::InvalidPort
        );
        assert_eq!(
            evaluate_redirect(
                "shop.database.windows.net",
                "worker.database.usgovcloudapi.net",
                11001,
                &[("applicationIntent", "ReadOnly")],
            ),
            RedirectDecision::CloudOutsideOrigin
        );
        assert_eq!(
            evaluate_redirect(
                "shop.database.windows.net",
                "database.windows.net.evil.example",
                11001,
                &[("applicationIntent", "ReadOnly")],
            ),
            RedirectDecision::CloudOutsideOrigin
        );
        assert_eq!(
            evaluate_redirect("sql01.corp.local", "sql02.corp.local", 1433, &[]),
            RedirectDecision::RequiresReadOnlyIntent
        );
        assert_eq!(
            evaluate_redirect("sql01.corp.local", "sql02.corp.local", 1433, &[("applicationIntent", "ReadWrite")]),
            RedirectDecision::RequiresReadOnlyIntent
        );
        assert_eq!(
            evaluate_redirect("sql01.corp.local", "sql02.corp.local", 1433, &[("applicationIntent", "ReadOnly")]),
            RedirectDecision::Allowed
        );
        assert_eq!(
            evaluate_redirect("sql01.corp.local", "", 1433, &[("applicationIntent", "ReadOnly")]),
            RedirectDecision::InvalidTarget
        );
    }

    #[test]
    fn redirect_refuses_forbidden_addresses_and_trailing_dots_even_with_readonly_intent() {
        for forbidden in [
            "169.254.169.254",
            "127.0.0.1",
            "127.0.0.2",
            "0.0.0.0",
            "0.1.2.3",
            "::1",
            "[::1]",
            "::",
            "[::]",
            "fe80::1",
            "[fe80::1]",
            "febf::1",
            "fe80::1%eth0",
            "::ffff:169.254.169.254",
            "[::ffff:127.0.0.1]",
            "::ffff:7f00:1",
            "::ffff:0.1.2.3",
            "[::ffff:0.1.2.3]",
            "::127.0.0.1",
            "::169.254.169.254",
            "::0.0.0.0",
            "::0.1.2.3",
            "localhost",
            "LOCALHOST",
            "sub.localhost",
            "sub.localhost.",
            "localhost.",
            "127.1",
            "2130706433",
            "0x7f000001",
            "0X7F000001",
            "0177.0.0.1",
            "sql02.corp.local.",
            "worker.database.windows.net.",
        ] {
            assert_eq!(
                evaluate_redirect("sql01.corp.local", forbidden, 1433, &[("applicationIntent", "ReadOnly")]),
                RedirectDecision::InvalidTarget,
                "on-prem ReadOnly redirect must refuse {forbidden}"
            );
        }
        assert_eq!(
            evaluate_redirect(
                "shop.database.windows.net",
                "worker.database.windows.net.",
                11001,
                &[("applicationIntent", "ReadOnly")],
            ),
            RedirectDecision::InvalidTarget,
            "trailing dot must be refused on cloud redirect too"
        );
        // Non-forbidden bracketed IPv6 on ReadOnly on-prem is syntactically valid and allowed.
        assert_eq!(
            evaluate_redirect("sql01.corp.local", "[2001:db8::1]", 1433, &[("applicationIntent", "ReadOnly")]),
            RedirectDecision::Allowed
        );
    }
}
