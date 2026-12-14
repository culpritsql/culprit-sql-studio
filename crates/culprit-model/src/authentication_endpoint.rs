//! Pure authority and host checks shared by the authentication adapters.

/// Match a host against the Entra domains supplied by the admitted engine.
pub fn entra_host_allowed_for_suffixes(host: &str, suffixes: &[&str]) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    suffixes.iter().any(|suffix| host.len() > suffix.len() && host.ends_with(suffix))
}

/// Hosts that may receive an Amazon RDS IAM authentication token: RDS and Aurora endpoints (including RDS Proxy).
pub fn aws_iam_host_allowed(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    [".rds.amazonaws.com", ".rds.amazonaws.com.cn"]
        .iter()
        .any(|suffix| host.len() > suffix.len() && host.ends_with(suffix))
}

/// Regional identifier shared by native AWS authentication and request-signing adapters.
pub fn aws_region_valid(region: &str) -> bool {
    let parts: Vec<&str> = region.split('-').collect();
    parts.len() >= 3
        && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()))
        && parts.last().is_some_and(|p| p.chars().all(|c| c.is_ascii_digit()))
        && region.len() <= 25
}

/// `shop.abc123.us-east-1.rds.amazonaws.com` → `us-east-1`.
pub fn region_from_host(host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    let rds = labels.iter().rposition(|l| *l == "rds")?;
    let region = labels.get(rds.checked_sub(1)?)?;
    aws_region_valid(region).then(|| region.to_string())
}

/// `us-east-1` → `use1`, `eu-central-1` → `euc1`, `ap-southeast-2` → `apse2`, `us-gov-west-1` → `usgw1`.
pub fn region_short(region: &str) -> String {
    region
        .split('-')
        .map(|part| match part {
            "east" => "e".to_string(),
            "west" => "w".to_string(),
            "north" => "n".to_string(),
            "south" => "s".to_string(),
            "central" => "c".to_string(),
            "northeast" => "ne".to_string(),
            "northwest" => "nw".to_string(),
            "southeast" => "se".to_string(),
            "southwest" => "sw".to_string(),
            "gov" => "g".to_string(),
            other => other.to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::aws_iam_host_allowed;

    #[test]
    fn iam_tokens_only_go_to_rds_hosts() {
        assert!(aws_iam_host_allowed("shop.abc123.us-east-1.rds.amazonaws.com"));
        assert!(aws_iam_host_allowed("shop.cluster-ro-abc123.eu-central-1.rds.amazonaws.com."));
        assert!(aws_iam_host_allowed("shop.abc123.cn-north-1.rds.amazonaws.com.cn"));
        assert!(!aws_iam_host_allowed("rds.amazonaws.com"));
        assert!(!aws_iam_host_allowed("shop.rds.amazonaws.com.attacker.example"));
        assert!(!aws_iam_host_allowed("evilrds.amazonaws.com.example"));
        assert!(!aws_iam_host_allowed("shop.database.windows.net"));
    }
}
