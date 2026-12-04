use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum AuthKind {
    #[default]
    Password,
    /// Microsoft Entra ID through the Azure CLI's signed-in account. No secret is stored.
    Entra,
    /// Amazon RDS IAM database authentication: a short-lived token from the AWS CLI's signed-in account. No secret is stored.
    #[serde(rename = "aws-iam")]
    AwsIam,
    None,
}
