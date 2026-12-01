//! Pluggable warehouse alert evaluation and outbound delivery (`culprit collect notify`).

use crate::output::{Format, Out};
use clap::Subcommand;
use culprit_core::{Error, Result, format, t};
use culprit_engine::notify::NotifierConfig;
use culprit_notify::AlertBatchInput;
use culprit_read::cancellation::CollectionCancellation;
use std::{
    io::Read,
    path::{Path, PathBuf},
};

const MAX_BATCH_INPUT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Subcommand)]
pub(crate) enum NotifyCommand {
    #[command(about = culprit_core::t!("notify.cli.validate"))]
    Validate {
        #[arg(long, value_name = "FILE", help = culprit_core::t!("notify.cli.config"))]
        config: PathBuf,
    },
    #[command(about = culprit_core::t!("notify.cli.evaluate"))]
    Evaluate {
        #[arg(long, value_name = "FILE", help = culprit_core::t!("notify.cli.config"))]
        config: PathBuf,
        #[arg(long, value_name = "FILE", help = culprit_core::t!("notify.cli.input"))]
        input: PathBuf,
        #[arg(long, help = culprit_core::t!("notify.cli.dry_run"))]
        dry_run: bool,
    },
}

pub(crate) async fn run(command: NotifyCommand, out: &Out) -> Result<u8> {
    match command {
        NotifyCommand::Validate { config } => {
            let _ = NotifierConfig::from_file(&config)?;
            out.done(&t!("notify.cli.valid"));
            Ok(0)
        }
        NotifyCommand::Evaluate { config, input, dry_run } => {
            let cfg = NotifierConfig::from_file(&config)?;
            let batch = read_batch(&input)?;
            let cancellation = CollectionCancellation::default();
            let report = crate::collection_shutdown::run(
                &cancellation,
                cfg.evaluate_and_deliver(&batch, dry_run, &cancellation),
            )
            .await?;
            if out.format() == Format::Json {
                out.value(
                    &serde_json::to_value(&report).map_err(|_| Error::internal(t!("notify.delivery.encode_failed")))?,
                );
            } else {
                if let Some(warning) = &report.warning {
                    eprintln!("{}", out.yellow(warning));
                }
                out.done(&t!(
                    "notify.cli.evaluated",
                    events = format::count(report.events_emitted as f64),
                    deliveries = format::count(report.deliveries.len() as f64)
                ));
            }
            Ok(0)
        }
    }
}

fn read_batch(path: &Path) -> Result<AlertBatchInput> {
    let mut bytes = Vec::new();
    if path.as_os_str() == "-" {
        std::io::stdin()
            .lock()
            .take(MAX_BATCH_INPUT_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::invalid(t!("notify.cli.invalid_input")))?;
    } else {
        std::fs::File::open(path)
            .map_err(|_| Error::invalid(t!("notify.cli.invalid_input")))?
            .take(MAX_BATCH_INPUT_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::invalid(t!("notify.cli.invalid_input")))?;
    }
    if bytes.len() as u64 > MAX_BATCH_INPUT_BYTES {
        return Err(Error::invalid(t!("notify.cli.invalid_input")));
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::invalid(t!("notify.cli.invalid_input")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use culprit_notify::{IncidentAlertInput, RecordedTransport};

    #[tokio::test]
    async fn notify_cli_parses_validates_offline_and_delivers_signed_webhook_end_to_end() {
        let cli =
            crate::Cli::try_parse_from(["culprit", "collect", "notify", "validate", "--config", "/tmp/notify.json"])
                .unwrap();
        assert!(matches!(cli.command, crate::Command::Collect(crate::collect_cmd::CollectCommand::Notify(_))));

        let temp = std::env::temp_dir().join(format!("culprit-notify-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).unwrap();
        let state_dir = temp.join("state");
        let cfg_path = temp.join("notify.json");
        std::fs::write(
            &cfg_path,
            serde_json::to_vec(&serde_json::json!({
                "state": state_dir,
                "policy": { "novelty_horizon_seconds": 3600, "min_consecutive_windows": 1 },
                "credentials": {
                    "wh_secret": {
                        "kind": "password-environment",
                        "username": "culprit",
                        "variable": "CULPRIT_TEST_NOTIFY_HMAC"
                    }
                },
                "routes": [{
                    "name": "ops_webhook",
                    "sink": "webhook",
                    "categories": ["incident"],
                    "min_severity": "high",
                    "settings": {
                        "origin": "https://hooks.example.com",
                        "path": "/culprit",
                        "signing_credential": "wh_secret"
                    }
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        // Offline validation succeeds without CULPRIT_TEST_NOTIFY_HMAC being set!
        let cfg = NotifierConfig::from_file(&cfg_path).unwrap();
        let batch = AlertBatchInput {
            evaluated_at: "2026-11-25T12:00:00Z".into(),
            incidents: vec![IncidentAlertInput {
                engine: Some(culprit_core::Engine::Postgres),
                target_id: "db:postgres:shop".into(),
                original_scope_id: "s1".into(),
                original_source: "postgres.activity".into(),
                episode_id: "ep1".into(),
                controller_version: 1,
                revision: "1".into(),
                lifecycle: "active".into(),
                first_recorded_observation: "2026-11-25T11:59:00Z".into(),
                observed_until: "2026-11-25T11:59:30Z".into(),
                connection_alias: "shop-prod".into(),
                database_name: Some("shop".into()),
                environment: Some("production".into()),
                title: "Blocking chain on orders".into(),
                victim_summary: "4 sessions blocked".into(),
                culprit_query: Some("UPDATE orders SET total = 99 WHERE id = 7".into()),
                developer_action: "Commit open transaction.".into(),
                verification: "Check blocked sessions.".into(),
            }],
            ..Default::default()
        };

        struct FixedCred;
        impl culprit_auth::CredentialResolver for FixedCred {
            fn bearer(&self, _: &str) -> Result<std::sync::Arc<dyn culprit_auth::BearerTokenProvider>> {
                Err(Error::invalid("no"))
            }
            fn database(&self, _: &str) -> Result<std::sync::Arc<dyn culprit_auth::DatabaseTokenProvider>> {
                Err(Error::invalid("no"))
            }
            fn validate_password(&self, profile: &str) -> Result<()> {
                (profile == "wh_secret").then_some(()).ok_or_else(|| Error::invalid("missing"))
            }
            fn password(&self, profile: &str) -> Result<culprit_auth::PasswordCredential> {
                self.validate_password(profile)?;
                Ok(culprit_auth::PasswordCredential {
                    username: "culprit".into(),
                    password: zeroize::Zeroizing::new("hmac-key-test".into()),
                })
            }
        }

        let transport = RecordedTransport::default();
        let notifier = culprit_engine::notify::builtin_notifier();
        let cancellation = CollectionCancellation::default();
        let evaluate =
            |dry_run| cfg.evaluate_with_credentials(&batch, dry_run, &notifier, &FixedCred, &transport, &cancellation);
        let preview = evaluate(true).await.unwrap();
        assert_eq!(preview.events_emitted, 1);
        assert!(preview.warning.is_none());
        assert!(!state_dir.exists());

        std::fs::create_dir(&state_dir).unwrap();
        let journal = state_dir.join("notify-dedup.json");
        let old =
            br#"{"episodes":{},"findings":{},"regressions":{"shop|q1":"2026-11-25T12:00:00Z"},"availability":{}}"#;
        for original in [old.as_slice(), b"{".as_slice()] {
            std::fs::write(&journal, original).unwrap();
            let preview = evaluate(true).await.unwrap();
            assert_eq!(preview.events_emitted, 1);
            assert!(preview.warning.is_none());
            assert_eq!(std::fs::read(&journal).unwrap(), original);
            assert!(!state_dir.join("notify-dedup.lock").exists());
            assert!(transport.calls().is_empty());
        }

        std::fs::write(&journal, old).unwrap();
        let r1 = evaluate(false).await.unwrap();
        assert_eq!(r1.events_emitted, 1);
        assert_eq!(r1.deliveries.len(), 1);
        assert_eq!(transport.calls().len(), 1);
        let warning = t!("notify.store.discarded");
        assert_eq!(serde_json::to_value(&r1).unwrap()["warning"], warning);
        assert_ne!(std::fs::read(&journal).unwrap(), old);

        // A later preview and a later delivery both see the persisted episode.
        for dry_run in [true, false] {
            let next = evaluate(dry_run).await.unwrap();
            assert_eq!(next.events_emitted, 0);
            assert!(serde_json::to_value(&next).unwrap().get("warning").is_none());
            assert_eq!(transport.calls().len(), 1);
        }

        // Even a failed first delivery must surface the discard, and only on the run that discarded.
        std::fs::write(&journal, old).unwrap();
        let offline = RecordedTransport::with_replies([Err(Error::internal("offline").with_hint("retry"))]);
        let error = cfg
            .evaluate_with_credentials(&batch, false, &notifier, &FixedCred, &offline, &cancellation)
            .await
            .unwrap_err();
        assert_eq!(error.hint, Some(format!("retry\n{warning}")));
        let pending = std::fs::read(&journal).unwrap();
        let mut too_precise = batch.clone();
        too_precise.evaluated_at = format!("2026-11-25T12:00:00.{}Z", "0".repeat(44));
        too_precise.incidents[0].episode_id = "ep2".into();
        let error = cfg
            .evaluate_with_credentials(&too_precise, false, &notifier, &FixedCred, &transport, &cancellation)
            .await
            .unwrap_err();
        assert_eq!(error.code, culprit_core::ErrorCode::InvalidInput);
        assert_eq!(std::fs::read(&journal).unwrap(), pending);
        assert_eq!(transport.calls().len(), 1);
        let retry = evaluate(false).await.unwrap();
        assert_eq!(retry.events_emitted, 0);
        assert_eq!(retry.deliveries.len(), 1);
        assert!(retry.warning.is_none());

        // An episode-only v2 journal has the same state shape, including this already-triggered episode.
        let mut v2: serde_json::Value = serde_json::from_slice(&std::fs::read(&journal).unwrap()).unwrap();
        v2["format"] = "culprit.notify.v2".into();
        let v2 = serde_json::to_vec(&v2).unwrap();
        std::fs::write(&journal, &v2).unwrap();
        let calls = transport.calls().len();
        let preview = evaluate(true).await.unwrap();
        assert_eq!(preview.events_emitted, 1);
        assert!(preview.warning.is_none());
        assert_eq!(transport.calls().len(), calls);
        assert_eq!(std::fs::read(&journal).unwrap(), v2);
        let replaced = evaluate(false).await.unwrap();
        assert_eq!(replaced.events_emitted, 1);
        assert_eq!(replaced.warning, Some(warning));
        assert_eq!(transport.calls().len(), calls + 1);
        let next = evaluate(false).await.unwrap();
        assert!(next.warning.is_none());
        assert_eq!(next.events_emitted, 0);
        assert_eq!(transport.calls().len(), calls + 1);

        check_github_label_warning(cfg, &batch, &FixedCred, &journal, old).await;
        let _ = std::fs::remove_dir_all(&temp);
    }

    async fn check_github_label_warning(
        mut cfg: NotifierConfig,
        batch: &AlertBatchInput,
        credentials: &dyn culprit_auth::CredentialResolver,
        journal: &Path,
        discarded_journal: &[u8],
    ) {
        use culprit_notify::{HttpMethod, OutboundHttpResponse};
        use serde_json::json;

        cfg.routes.insert(
            0,
            serde_json::from_value(json!({
                "name": "issues", "sink": "github-issues", "categories": ["incident"],
                "settings": { "owner": "example", "repo": "shop", "token_credential": "wh_secret" }
            }))
            .unwrap(),
        );
        let notifier = culprit_engine::notify::builtin_notifier();
        let cancellation = CollectionCancellation::default();
        let evaluate = async |transport: &RecordedTransport| {
            cfg.evaluate_with_credentials(batch, false, &notifier, credentials, transport, &cancellation).await
        };
        let repair = t!("notify.github.repair_label", number = "42", label = "culprit");
        let warnings = format!("{}\n{repair}", t!("notify.store.discarded"));

        for webhook_status in [200, 503] {
            std::fs::write(journal, discarded_journal).unwrap();
            let replies = [
                (200, json!([])),
                (200, json!({"permissions":{"push":true}})),
                (200, json!({"name":"culprit"})),
                (201, json!({"number":42, "labels":[]})),
                (200, json!([])),
                (webhook_status, json!({})),
                (200, json!({})),
            ];
            let transport =
                RecordedTransport::with_replies(replies.map(|(status, value)| {
                    Ok(OutboundHttpResponse { status, body: serde_json::to_vec(&value).unwrap() })
                }));
            let run = evaluate(&transport).await;
            if webhook_status == 200 {
                let report = run.unwrap();
                assert_eq!(report.warning.as_deref(), Some(warnings.as_str()));
                let output = serde_json::to_value(report).unwrap();
                assert_eq!(output["warning"], warnings);
                assert_eq!(output["deliveries"][0]["external_id"], "42");
                assert_eq!(output["deliveries"][0]["warning"], repair);
                assert!(output["deliveries"][1].get("warning").is_none());
            } else {
                assert_eq!(run.unwrap_err().hint.as_deref(), Some(warnings.as_str()));
            }
            assert_eq!(transport.calls().len(), 6);
            assert_eq!(transport.calls()[4].method, HttpMethod::Post);
            assert!(transport.calls()[4].url.ends_with("/issues/42/labels"));
            let next = evaluate(&transport).await.unwrap();
            assert!(next.warning.is_none());
            assert!(next.deliveries.iter().all(|delivery| delivery.sink == "webhook"));
            assert_eq!(transport.calls().len(), if webhook_status == 200 { 6 } else { 7 });
        }
    }
}
