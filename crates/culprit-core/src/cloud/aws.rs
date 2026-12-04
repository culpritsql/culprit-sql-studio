//! Pure AWS endpoint and regional identity facts, shared by authentication and cloud adapters.
/// Connection-option marker for the built-in RDS certificate authorities. It never weakens TLS validation.
pub const RDS_CA: &str = "rds";

pub use culprit_model::authentication_endpoint::{aws_region_valid as valid_region, region_from_host, region_short};
