//! Cloud database discovery to sharded collector configuration (`culprit collect sync-inventory`).

use crate::{
    conn_cmd::CloudArg,
    output::{Format, Out},
};
use clap::{
    Args, ValueEnum,
    builder::{PossibleValuesParser, TypedValueParser},
};
use culprit_collector_host::fleet::onboarding::OnboardingOptions;
use culprit_core::{Error, Result, format, t};
use culprit_workspace::{
    Cloud, DiscoveryResult, Workspace,
    inventory_onboarding::{
        HelmValuesRenderer, InventoryRenderer, JsonConfigRenderer, PlannedInventory,
        plan_discovered_inventory_with_owner_in,
        presets::{
            AWS_CLICKHOUSE_DEFAULTS, AZURE_ADX_DEFAULTS, AwsOptions, AzureOptions, ONBOARDING_PRESETS,
            OnboardingPreset, TargetOptions,
        },
        write_rendered_artifacts,
    },
};
use serde::Serialize;
use std::{
    io::Read,
    path::{Path, PathBuf},
};

const MAX_DISCOVERY_JSON_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum RenderFormatChoice {
    Helm,
    CollectorJson,
}

fn target_kind_parser() -> impl TypedValueParser<Value = &'static OnboardingPreset> {
    PossibleValuesParser::new(ONBOARDING_PRESETS.iter().map(OnboardingPreset::name)).map(|name| {
        ONBOARDING_PRESETS.iter().find(|preset| preset.name() == name).expect("the parser admitted a registered preset")
    })
}

#[derive(Args)]
pub(crate) struct SyncInventoryArgs {
    #[arg(long, value_enum, conflicts_with = "discovered_json", required_unless_present = "discovered_json", help = culprit_core::t!("onboarding.cli.cloud"))]
    pub cloud: Option<CloudArg>,
    #[arg(long, value_name = "FILE", help = culprit_core::t!("onboarding.cli.discovered_json"))]
    pub discovered_json: Option<PathBuf>,
    /// AWS region(s) to scan when `--cloud aws` is selected.
    #[arg(long = "region", value_name = "REGION")]
    pub regions: Vec<String>,
    /// Optional search terms restricting discovery to matching database/server names.
    pub terms: Vec<String>,
    #[arg(long, default_value_t = 1, help = culprit_core::t!("onboarding.cli.shards"))]
    pub shards: u32,
    #[arg(long, default_value = "shard", help = culprit_core::t!("onboarding.cli.shard_prefix"))]
    pub shard_prefix: String,
    #[arg(long, value_enum, default_value = "helm", help = culprit_core::t!("onboarding.cli.format"))]
    pub render_format: RenderFormatChoice,
    #[arg(long, value_name = "DIR", help = culprit_core::t!("onboarding.cli.output_dir"))]
    pub output_dir: PathBuf,
    #[arg(long, help = culprit_core::t!("onboarding.cli.exclude_production"))]
    pub exclude_production: bool,
    #[arg(long, default_value = "database-telemetry", help = culprit_core::t!("onboarding.cli.pipeline"))]
    pub pipeline: String,
    #[arg(long, value_parser = target_kind_parser(), help = culprit_core::t!("onboarding.cli.target_kind"))]
    pub target_kind: Option<&'static OnboardingPreset>,
    #[arg(long)]
    pub storage_account: Option<String>,
    #[arg(long, default_value = AZURE_ADX_DEFAULTS.storage_container)]
    pub storage_container: String,
    #[arg(long)]
    pub adx_endpoint: Option<String>,
    #[arg(long, default_value = AZURE_ADX_DEFAULTS.database)]
    pub adx_database: String,
    #[arg(long)]
    pub tenant_id: Option<String>,
    #[arg(long)]
    pub client_id: Option<String>,
    #[arg(long)]
    pub s3_bucket: Option<String>,
    #[arg(long, default_value = AWS_CLICKHOUSE_DEFAULTS.region)]
    pub s3_region: String,
    #[arg(long, value_name = "AWS_ACCOUNT_ID", help = culprit_core::t!("onboarding.cli.s3_expected_owner"))]
    pub s3_expected_owner: Option<String>,
    #[arg(long)]
    pub clickhouse_endpoint: Option<String>,
    #[arg(long, default_value = AWS_CLICKHOUSE_DEFAULTS.database)]
    pub clickhouse_database: String,
    #[arg(long)]
    pub aws_profile: Option<String>,
    #[arg(long, default_value = AWS_CLICKHOUSE_DEFAULTS.user)]
    pub clickhouse_user: String,
    #[arg(long, default_value = AWS_CLICKHOUSE_DEFAULTS.password_env)]
    pub clickhouse_password_env: String,
    #[arg(long, default_value = "/var/lib/culprit")]
    pub runtime_root: PathBuf,
}

#[derive(Serialize)]
struct SyncInventorySummary {
    format: &'static str,
    shards: usize,
    total_targets: u32,
    skipped_production: u32,
    output_dir: PathBuf,
    files: Vec<PathBuf>,
}

pub(crate) async fn run(
    args: SyncInventoryArgs,
    out: &Out,
    roster: std::sync::Arc<culprit_core::Roster>,
) -> Result<u8> {
    let options = OnboardingOptions {
        shard_count: args.shards,
        shard_prefix: args.shard_prefix.clone(),
        include_production: !args.exclude_production,
        explicit_query_history: false,
    };
    let cloud = args.cloud.map(|cloud| match cloud {
        CloudArg::Azure => Cloud::Azure,
        CloudArg::Aws => Cloud::Aws,
    });
    let PlannedInventory { plan, aws_owner } = match (&args.discovered_json, cloud) {
        (Some(path), _) => plan_discovered_inventory_with_owner_in(&read_discovery_json(path)?, &options, &roster)?,
        (None, Some(cloud)) => {
            if cloud == Cloud::Azure && !args.regions.is_empty() {
                return Err(Error::invalid(t!("cli.discover.region_aws")));
            }
            Workspace::open(roster)?.plan_cloud_inventory_in(cloud, &args.regions, &args.terms, &options).await?
        }
        (None, None) => return Err(Error::invalid(t!("onboarding.invalid_options"))),
    };

    let preset = args.target_kind.unwrap_or_else(|| OnboardingPreset::for_discovery(cloud));
    let target_spec = preset.configure(
        args.pipeline,
        TargetOptions {
            azure: AzureOptions {
                storage_account: args.storage_account,
                storage_container: Some(args.storage_container),
                endpoint: args.adx_endpoint,
                database: Some(args.adx_database),
                tenant_id: args.tenant_id,
                client_id: args.client_id,
            },
            aws: AwsOptions {
                bucket: args.s3_bucket,
                region: Some(args.s3_region),
                expected_owner: args.s3_expected_owner,
                endpoint: args.clickhouse_endpoint,
                database: Some(args.clickhouse_database),
                profile: args.aws_profile,
                user: Some(args.clickhouse_user),
                password_env: Some(args.clickhouse_password_env),
            },
        },
        aws_owner,
    )?;

    let json_renderer = JsonConfigRenderer { runtime_root: args.runtime_root };
    let renderer: &dyn InventoryRenderer = match args.render_format {
        RenderFormatChoice::Helm => &HelmValuesRenderer,
        RenderFormatChoice::CollectorJson => &json_renderer,
    };

    let artifacts = renderer.render(&plan, &target_spec)?;
    let files = write_rendered_artifacts(&args.output_dir, &artifacts)?;

    if out.format() == Format::Json {
        let summary = SyncInventorySummary {
            format: renderer.format_name(),
            shards: plan.shards.len(),
            total_targets: plan.total_targets,
            skipped_production: plan.skipped_production,
            output_dir: args.output_dir,
            files,
        };
        out.value(&serde_json::to_value(&summary).map_err(|e| Error::internal(e.to_string()))?);
    } else {
        out.done(&t!(
            "onboarding.cli.written",
            files = format::count(files.len() as f64),
            shards = format::count(plan.shards.len() as f64),
            targets = format::count(f64::from(plan.total_targets)),
            dir = args.output_dir.display().to_string()
        ));
    }
    Ok(0)
}

fn read_discovery_json(path: &Path) -> Result<DiscoveryResult> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| Error::invalid(t!("onboarding.invalid_discovered_json")))?
        .take(MAX_DISCOVERY_JSON_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::invalid(t!("onboarding.invalid_discovered_json")))?;
    if bytes.len() as u64 > MAX_DISCOVERY_JSON_BYTES {
        return Err(Error::invalid(t!("onboarding.invalid_discovered_json")));
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::invalid(t!("onboarding.invalid_discovered_json")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[tokio::test]
    async fn blank_excluded_aws_rows_cannot_supply_or_change_the_rendered_bucket_owner() {
        let dir = std::env::temp_dir().join(format!("culprit-sync-inventory-owner-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let input = dir.join("discovery.json");
        let roster = std::sync::Arc::new(
            culprit_portable_roster::builtin_subset(&[culprit_core::engine_ids::POSTGRES]).unwrap(),
        );
        let target = serde_json::json!({
            "alias": "warehouse", "cloud": "azure", "engine": "postgres", "environment": "staging",
            "server": "fixture-pg", "host": "fixture-pg.postgres.database.azure.com", "database": "shop",
            "location": "west", "subscription": "fixture", "resource_group": "fixture-group"
        });
        let excluded = serde_json::json!({
            "alias": "skipped", "cloud": "aws", "engine": "mysql", "environment": "staging",
            "server": "skipped", "host": " ", "database": "shop",
            "location": "us-east-1", "subscription": "321098765432", "resource_group": ""
        });
        let mut configs = Vec::new();
        for aws in [false, true] {
            let mut target = target.clone();
            if aws {
                target["cloud"] = serde_json::json!("aws");
                target["host"] = serde_json::json!("fixture-pg.rds.amazonaws.com");
                target["subscription"] = serde_json::json!("123456789012");
                target["region"] = serde_json::json!("us-east-1");
            }
            for include_blank in [false, true] {
                let mut items = vec![target.clone()];
                if include_blank {
                    items.push(excluded.clone());
                }
                let discovery = serde_json::json!({"items": items, "has_more": false, "warnings": []});
                std::fs::write(&input, serde_json::to_vec(&discovery).unwrap()).unwrap();
                let output = dir.join(format!("output-{aws}-{include_blank}"));
                let cli = crate::Cli::try_parse_from([
                    "culprit",
                    "collect",
                    "sync-inventory",
                    "--discovered-json",
                    input.to_str().unwrap(),
                    "--output-dir",
                    output.to_str().unwrap(),
                    "--target-kind",
                    "clickhouse",
                    "--render-format",
                    "collector-json",
                    "--runtime-root",
                    dir.to_str().unwrap(),
                ])
                .unwrap();
                let crate::Command::Collect(crate::collect_cmd::CollectCommand::SyncInventory(args)) = cli.command
                else {
                    panic!("expected SyncInventory");
                };
                assert_eq!(run(*args, &Out::new(Format::Json), roster.clone()).await.unwrap(), 0);
                let shard = std::fs::read_dir(output).unwrap().next().unwrap().unwrap().path();
                configs.push(std::fs::read(shard.join("collector.json")).unwrap());
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
        let (pairs, remainder) = configs.as_chunks::<2>();
        assert!(remainder.is_empty());
        for ([without_blank, with_blank], owner) in pairs.iter().zip(["000000000000", "123456789012"]) {
            assert!(without_blank == with_blank, "the blank row changed collector.json for owner {owner}");
            let config: serde_json::Value = serde_json::from_slice(with_blank).unwrap();
            assert_eq!(config["recovery"]["options"]["expected_owner"], owner);
        }
    }

    #[tokio::test]
    async fn offline_inventory_skips_blank_excluded_targets_and_keeps_refusal_order() {
        let dir = std::env::temp_dir().join(format!("culprit-sync-inventory-review-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let input = dir.join("discovery.json");
        let output = dir.join("output");
        let mut discovery = serde_json::json!({
            "items": [{
                "alias": "warehouse",
                "cloud": "azure",
                "engine": "mssql",
                "environment": "staging",
                "server": "fixture",
                "host": " ",
                "database": "shop",
                "location": "local",
                "subscription": "fixture-subscription",
                "resource_group": "fixture-group"
            }],
            "has_more": false,
            "warnings": []
        });
        let roster =
            std::sync::Arc::new(culprit_portable_roster::builtin_subset(&[culprit_core::engine_ids::SQLITE]).unwrap());
        let mut errors = Vec::new();
        for (host, has_more, shards) in
            [(" ", false, "1"), ("fixture.test", true, "0"), ("fixture.test", true, "1"), ("fixture.test", false, "1")]
        {
            discovery["items"][0]["host"] = serde_json::json!(host);
            discovery["has_more"] = serde_json::json!(has_more);
            std::fs::write(&input, serde_json::to_vec(&discovery).unwrap()).unwrap();
            let cli = crate::Cli::try_parse_from([
                "culprit",
                "collect",
                "sync-inventory",
                "--discovered-json",
                input.to_str().unwrap(),
                "--output-dir",
                output.to_str().unwrap(),
                "--shards",
                shards,
            ])
            .unwrap();
            let crate::Command::Collect(crate::collect_cmd::CollectCommand::SyncInventory(args)) = cli.command else {
                panic!("expected SyncInventory");
            };
            errors.push(run(*args, &Out::new(Format::Json), roster.clone()).await.unwrap_err());
        }
        assert!(!output.exists());
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(errors[0].message, t!("onboarding.no_targets"));
        assert_eq!(errors[1].message, t!("onboarding.invalid_options"));
        assert_eq!(errors[2].message, t!("onboarding.discovery_incomplete"));
        assert_eq!(errors[3].hint.as_deref(), Some("mssql"));
    }

    #[test]
    fn target_kind_values_come_from_the_preset_registration() {
        let command = target_kind_parser();
        let names = command.possible_values().unwrap().map(|value| value.get_name().to_owned()).collect::<Vec<_>>();
        assert_eq!(names, ["adx", "clickhouse"]);
        let args = ["culprit", "collect", "sync-inventory", "--cloud", "aws", "--output-dir", "/tmp/out"];
        for preset in ONBOARDING_PRESETS {
            let cli = crate::Cli::try_parse_from(args.into_iter().chain(["--target-kind", preset.name()])).unwrap();
            let crate::Command::Collect(crate::collect_cmd::CollectCommand::SyncInventory(args)) = cli.command else {
                panic!("expected SyncInventory");
            };
            assert_eq!(args.target_kind.unwrap().name(), preset.name());
        }
        assert!(crate::Cli::try_parse_from(args.into_iter().chain(["--target-kind", "unknown"])).is_err());
    }

    #[test]
    fn cli_parses_sync_inventory_offline_and_cloud_modes() {
        let parsed = crate::Cli::try_parse_from([
            "culprit",
            "collect",
            "sync-inventory",
            "--discovered-json",
            "estate.json",
            "--shards",
            "4",
            "--render-format",
            "helm",
            "--output-dir",
            "/tmp/out",
        ])
        .unwrap();
        let crate::Command::Collect(crate::collect_cmd::CollectCommand::SyncInventory(args)) = parsed.command else {
            panic!("expected SyncInventory")
        };
        assert_eq!(args.shards, 4);
        assert_eq!(args.render_format, RenderFormatChoice::Helm);

        assert!(
            crate::Cli::try_parse_from([
                "culprit",
                "collect",
                "sync-inventory",
                "--cloud",
                "azure",
                "--discovered-json",
                "estate.json",
                "--output-dir",
                "/tmp/out",
            ])
            .is_err(),
            "--cloud and --discovered-json must conflict"
        );
    }
}
