//! Cloud onboarding composition selects a warehouse and its paired recovery store together.

use super::OnboardingTargetSpec;
use culprit_cloud::Cloud;
use culprit_model::error::Result;

struct AzureAdxDefaults {
    pub storage_account: &'static str,
    pub storage_container: &'static str,
    pub endpoint: &'static str,
    pub database: &'static str,
}

const AZURE_ADX_DEFAULTS: AzureAdxDefaults = AzureAdxDefaults {
    storage_account: "replacewithstorageacct",
    storage_container: "culprit-native",
    endpoint: "https://replace-cluster.westeurope.kusto.windows.net",
    database: "culprit",
};

struct AwsClickHouseDefaults {
    pub bucket: &'static str,
    pub region: &'static str,
    pub expected_owner: &'static str,
    pub endpoint: &'static str,
    pub database: &'static str,
    pub user: &'static str,
    pub password_env: &'static str,
}

const AWS_CLICKHOUSE_DEFAULTS: AwsClickHouseDefaults = AwsClickHouseDefaults {
    bucket: "replace-culprit-archive",
    region: "us-east-1",
    expected_owner: "000000000000",
    endpoint: "https://clickhouse.internal:8443",
    database: "culprit",
    user: "culprit_writer",
    password_env: "CULPRIT_CLICKHOUSE_PASSWORD",
};

#[derive(Default)]
pub struct TargetOptions {
    pub endpoint: Option<String>,
    pub database: Option<String>,
    pub user: Option<String>,
    pub password_env: Option<String>,
    pub azure: AzureOptions,
    pub aws: AwsOptions,
}

#[derive(Default)]
pub struct AzureOptions {
    pub storage_account: Option<String>,
    pub storage_container: Option<String>,
    pub tenant_id: Option<String>,
    pub client_id: Option<String>,
}

#[derive(Default)]
pub struct AwsOptions {
    pub bucket: Option<String>,
    pub region: Option<String>,
    pub expected_owner: Option<String>,
    pub profile: Option<String>,
}

#[derive(Clone, Copy, Debug)]
pub struct OnboardingPreset {
    name: &'static str,
    cloud: Cloud,
    build: fn(String, TargetOptions, Option<String>) -> Result<OnboardingTargetSpec>,
}

const AZURE_ADX: OnboardingPreset = OnboardingPreset { name: "adx", cloud: Cloud::Azure, build: azure_adx };
const AWS_CLICKHOUSE: OnboardingPreset =
    OnboardingPreset { name: "clickhouse", cloud: Cloud::Aws, build: aws_clickhouse };

pub static ONBOARDING_PRESETS: &[OnboardingPreset] = &[AZURE_ADX, AWS_CLICKHOUSE];

impl OnboardingPreset {
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// Offline input keeps the documented default, independently of its admitted source accounts.
    pub fn for_discovery(cloud: Option<Cloud>) -> &'static Self {
        let cloud = cloud.unwrap_or(Cloud::Azure);
        ONBOARDING_PRESETS.iter().find(|preset| preset.cloud == cloud).expect("one default for each supported cloud")
    }

    pub fn configure(
        &self,
        pipeline: String,
        options: TargetOptions,
        discovered_owner: Option<String>,
    ) -> Result<OnboardingTargetSpec> {
        let target = (self.build)(pipeline, options, discovered_owner)?;
        target.validate()?;
        Ok(target)
    }
}

fn azure_adx(pipeline: String, options: TargetOptions, _: Option<String>) -> Result<OnboardingTargetSpec> {
    if options.user.is_some() || options.password_env.is_some() {
        return Err(culprit_model::error::Error::invalid(culprit_model::message!(
            "onboarding.target_password_unsupported"
        )));
    }
    let a = options.azure;
    let defaults = AZURE_ADX_DEFAULTS;
    Ok(OnboardingTargetSpec::AzureAdx {
        pipeline,
        storage_account: default_if_absent(a.storage_account, defaults.storage_account),
        storage_container: default_if_absent(a.storage_container, defaults.storage_container),
        adx_endpoint: default_if_absent(options.endpoint, defaults.endpoint),
        adx_database: default_if_absent(options.database, defaults.database),
        tenant_id: a.tenant_id,
        client_id: a.client_id,
    })
}

fn aws_clickhouse(
    pipeline: String,
    options: TargetOptions,
    discovered_owner: Option<String>,
) -> Result<OnboardingTargetSpec> {
    let a = options.aws;
    let defaults = AWS_CLICKHOUSE_DEFAULTS;
    Ok(OnboardingTargetSpec::AwsClickHouse {
        pipeline,
        s3_bucket: default_if_absent(a.bucket, defaults.bucket),
        s3_region: default_if_absent(a.region, defaults.region),
        s3_expected_owner: default_if_absent(a.expected_owner.or(discovered_owner), defaults.expected_owner),
        clickhouse_endpoint: default_if_absent(options.endpoint, defaults.endpoint),
        clickhouse_database: default_if_absent(options.database, defaults.database),
        aws_profile: a.profile,
        clickhouse_user: default_if_absent(options.user, defaults.user),
        clickhouse_password_env: default_if_absent(options.password_env, defaults.password_env),
    })
}

fn default_if_absent(value: Option<String>, default: &'static str) -> String {
    value.unwrap_or_else(|| default.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloud_and_offline_defaults_select_the_paired_target() {
        for (cloud, name) in [(None, "adx"), (Some(Cloud::Azure), "adx"), (Some(Cloud::Aws), "clickhouse")] {
            let preset = OnboardingPreset::for_discovery(cloud);
            let config = preset.configure("pipeline".into(), TargetOptions::default(), None).unwrap();
            assert_eq!(preset.name(), name);
            assert_eq!(matches!(config, OnboardingTargetSpec::AwsClickHouse { .. }), cloud == Some(Cloud::Aws));
        }
    }

    #[test]
    fn rejects_password_options_when_the_selected_target_uses_managed_identity() {
        let options = TargetOptions { user: Some("writer".into()), ..Default::default() };
        let preset = OnboardingPreset::for_discovery(Some(Cloud::Azure));
        let error = preset.configure("pipeline".into(), options, None).unwrap_err();
        assert_eq!(error.message, culprit_model::t!("onboarding.target_password_unsupported"));
    }

    #[test]
    fn explicit_bucket_owner_overrides_discovery_without_falling_back_on_invalid_input() {
        let preset = OnboardingPreset::for_discovery(Some(Cloud::Aws));
        for (explicit, discovered, expected) in [
            (None, None, "000000000000"),
            (None, Some("123456789012"), "123456789012"),
            (Some("987654321098"), Some("123456789012"), "987654321098"),
        ] {
            let options = TargetOptions {
                aws: AwsOptions { expected_owner: explicit.map(str::to_owned), ..AwsOptions::default() },
                ..TargetOptions::default()
            };
            let target = preset.configure("pipeline".into(), options, discovered.map(str::to_owned)).unwrap();
            let OnboardingTargetSpec::AwsClickHouse { s3_expected_owner, .. } = target else {
                panic!("unexpected preset");
            };
            assert_eq!(s3_expected_owner, expected);
        }
        let options = TargetOptions {
            aws: AwsOptions { expected_owner: Some("invalid".into()), ..AwsOptions::default() },
            ..TargetOptions::default()
        };
        let error = preset.configure("pipeline".into(), options, Some("123456789012".into())).unwrap_err();
        assert_eq!(error.message, culprit_model::t!("onboarding.invalid_s3_owner"));
    }
}
