//! Pluggable warehouse alert evaluation and outbound delivery (`culprit collect notify`).

use crate::output::{Format, Out, screen};
use clap::Subcommand;
use culprit_model::{
    error::{Error, Result},
    format, t,
};
use culprit_notify::AlertBatchInput;
use culprit_workspace::notify::{NotifierConfig, NotifyRunOptions};
use std::{
    io::Write,
    path::{Path, PathBuf},
};
use tokio_util::sync::CancellationToken;

const MAX_BATCH_INPUT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Subcommand)]
pub(crate) enum NotifyCommand {
    #[command(about = culprit_model::t!("notify.cli.validate"))]
    Validate {
        #[arg(long, value_name = "FILE", help = culprit_model::t!("notify.cli.config"))]
        config: PathBuf,
    },
    #[command(about = culprit_model::t!("notify.cli.evaluate"))]
    Evaluate {
        #[arg(long, value_name = "FILE", help = culprit_model::t!("notify.cli.config"))]
        config: PathBuf,
        #[arg(long, value_name = "FILE", help = culprit_model::t!("notify.cli.input"))]
        input: PathBuf,
        #[arg(long, help = culprit_model::t!("notify.cli.dry_run"))]
        dry_run: bool,
    },
}

pub(crate) async fn run(
    command: NotifyCommand,
    out: &Out,
    roster: std::sync::Arc<culprit_model::Roster>,
) -> Result<u8> {
    match command {
        NotifyCommand::Validate { config } => {
            let _ = NotifierConfig::from_file(&config)?;
            out.done(&t!("notify.cli.valid"));
            Ok(0)
        }
        NotifyCommand::Evaluate { config, input, dry_run } => {
            let cfg = NotifierConfig::from_file(&config)?;
            let batch = read_batch(&input)?;
            let cancellation = CancellationToken::new();
            let announce_discard = |notice: &str| {
                // JSON reports the discard only at completion, so a crash after replacement can lose the notice.
                if out.format() == Format::Json {
                    return Ok(true);
                }
                writeln!(std::io::stderr().lock(), "{}", screen(&out.yellow(notice)))?;
                Ok(false)
            };
            let options = NotifyRunOptions { dry_run, roster, announce_discard: &announce_discard };
            let report = crate::collection_shutdown::run(
                &cancellation,
                cfg.evaluate_and_deliver(&batch, options, &cancellation),
            )
            .await?;
            if out.format() == Format::Json {
                out.value(
                    &serde_json::to_value(&report).map_err(|_| Error::internal(t!("notify.delivery.encode_failed")))?,
                );
            } else {
                if let Some(warning) = &report.warning {
                    out.note(&out.yellow(warning));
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
    let bytes = crate::input::bytes_or_stdin(path, MAX_BATCH_INPUT_BYTES)
        .map_err(|_| Error::invalid(t!("notify.cli.invalid_input")))?;
    serde_json::from_slice(&bytes).map_err(|_| Error::invalid(t!("notify.cli.invalid_input")))
}

#[cfg(test)]
mod tests {
    use culprit_model::{
        derived_diagnosis::{AnsweredStatementKind, DerivedAttributionStatus},
        error::{Error, Result},
        t,
    };

    use super::*;
    use clap::Parser;
    use culprit_notify::{CaseStatement, IncidentAlertInput, RecordedTransport};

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
                engine: culprit_portable_roster::engine_ids::POSTGRES,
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
                statement: Some(CaseStatement {
                    sql: "UPDATE orders SET total = 99 WHERE id = 7".into(),
                    kind: AnsweredStatementKind::Responsible,
                    status: DerivedAttributionStatus::StatementConfirmed,
                }),
                developer_action: "Commit open transaction.".into(),
                verification: "Check blocked sessions.".into(),
                goes_on_in: None,
                goes_on_at: None,
                happened: None,
            }],
            ..Default::default()
        };

        // A preview must use the same selected owners as collection, before writing deduplication state.
        let input = temp.join("batch.json");
        std::fs::write(&input, serde_json::to_vec(&batch).unwrap()).unwrap();
        let out = Out::plain(Format::Json, Some(tempfile::tempfile().unwrap()));
        let preview = |owner| {
            let command = NotifyCommand::Evaluate { config: cfg_path.clone(), input: input.clone(), dry_run: true };
            let roster = culprit_portable_roster::builtin_subset(&[owner]).unwrap();
            crate::collect_cmd::run(
                crate::collect_cmd::CollectCommand::Notify(command),
                &out,
                std::sync::Arc::new(roster),
            )
        };
        assert!(preview(culprit_portable_roster::engine_ids::SQLITE).await.is_err());
        assert_eq!(preview(culprit_portable_roster::engine_ids::POSTGRES).await.unwrap(), 0);
        assert!(!state_dir.join("notify-dedup.lock").exists());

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
                Ok(culprit_auth::PasswordCredential { username: "culprit".into(), password: "hmac-key-test".into() })
            }
        }

        let transport = RecordedTransport::default();
        let notifier = culprit_workspace::notify::builtin_notifier();
        let cancellation = CancellationToken::new();
        let evaluate = |dry_run| {
            cfg.evaluate_with_credentials(
                &batch,
                NotifyRunOptions::new(dry_run, std::sync::Arc::new(culprit_portable_roster::builtin_roster())),
                &notifier,
                &FixedCred,
                &transport,
                &cancellation,
            )
        };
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
            .evaluate_with_credentials(
                &batch,
                NotifyRunOptions::new(false, std::sync::Arc::new(culprit_portable_roster::builtin_roster())),
                &notifier,
                &FixedCred,
                &offline,
                &cancellation,
            )
            .await
            .unwrap_err();
        assert_eq!(error.hint, Some(format!("retry\n{warning}")));
        let pending = std::fs::read(&journal).unwrap();
        let mut too_precise = batch.clone();
        too_precise.evaluated_at = format!("2026-11-25T12:00:00.{}Z", "0".repeat(44));
        too_precise.incidents[0].episode_id = "ep2".into();
        let error = cfg
            .evaluate_with_credentials(
                &too_precise,
                NotifyRunOptions::new(false, std::sync::Arc::new(culprit_portable_roster::builtin_roster())),
                &notifier,
                &FixedCred,
                &transport,
                &cancellation,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, culprit_model::error::ErrorCode::InvalidInput);
        assert_eq!(std::fs::read(&journal).unwrap(), pending);
        assert_eq!(transport.calls().len(), 1);
        let retry = evaluate(false).await.unwrap();
        assert_eq!(retry.events_emitted, 0);
        assert_eq!(retry.deliveries.len(), 1);
        assert!(retry.warning.is_none());

        // Both prior formats stored an episode under its pipe-joined key with a cached destination key.
        let mut old_journal: serde_json::Value = serde_json::from_slice(&std::fs::read(&journal).unwrap()).unwrap();
        let mut episode = old_journal["state"]["episodes"][0][1].clone();
        episode["dedup_key"] = batch.incidents[0].dedup_key().into();
        old_journal["state"]["episodes"] = serde_json::json!({"db:postgres:shop|s1|postgres.activity|ep1|1": episode});
        for format in ["culprit.notify.v2", "culprit.notify.v3"] {
            old_journal["format"] = format.into();
            let previous = serde_json::to_vec(&old_journal).unwrap();
            std::fs::write(&journal, &previous).unwrap();
            let calls = transport.calls().len();
            let preview = evaluate(true).await.unwrap();
            assert_eq!(preview.events_emitted, 1);
            assert!(preview.warning.is_none());
            assert_eq!(transport.calls().len(), calls);
            assert_eq!(std::fs::read(&journal).unwrap(), previous);
            let replaced = evaluate(false).await.unwrap();
            assert_eq!(replaced.events_emitted, 1);
            assert_eq!(replaced.warning, Some(warning.clone()));
            assert_eq!(transport.calls().len(), calls + 1);
            let next = evaluate(false).await.unwrap();
            assert!(next.warning.is_none());
            assert_eq!(next.events_emitted, 0);
            assert_eq!(transport.calls().len(), calls + 1);
        }

        check_empty_incident_components(&cfg, &batch, &FixedCred, &temp.join("input.json")).await;
        check_github_label_warning(cfg, &batch, &FixedCred, &journal, old).await;
        let _ = std::fs::remove_dir_all(&temp);
    }

    async fn check_empty_incident_components(
        cfg: &NotifierConfig,
        batch: &AlertBatchInput,
        credentials: &dyn culprit_auth::CredentialResolver,
        input: &Path,
    ) {
        // Both identities used to join to the same string. All four string fields arrive via CLI JSON.
        let mut batch = batch.clone();
        let template = batch.incidents.pop().unwrap();
        batch.incidents = [("", "|"), ("|", "")]
            .map(|(target, scope)| IncidentAlertInput {
                target_id: target.into(),
                original_scope_id: scope.into(),
                original_source: String::new(),
                episode_id: String::new(),
                ..template.clone()
            })
            .into();
        let keys: Vec<_> = batch.incidents.iter().map(IncidentAlertInput::dedup_key).collect();
        assert_ne!(keys[0], keys[1]);
        let notifier = culprit_workspace::notify::builtin_notifier();
        let transport = RecordedTransport::default();
        let cancel = CancellationToken::new();
        for transition in [culprit_notify::AlertTransition::Triggered, culprit_notify::AlertTransition::Resolved] {
            std::fs::write(input, serde_json::to_vec(&batch).unwrap()).unwrap();
            let from_file = read_batch(input).unwrap();
            let run = cfg
                .evaluate_with_credentials(
                    &from_file,
                    NotifyRunOptions::new(false, std::sync::Arc::new(culprit_portable_roster::builtin_roster())),
                    &notifier,
                    credentials,
                    &transport,
                    &cancel,
                )
                .await
                .unwrap();
            assert!(run.warning.is_none());
            assert_eq!(run.deliveries.len(), 2);
            for (delivery, key) in run.deliveries.iter().zip(&keys) {
                assert_eq!(delivery.transition, transition);
                assert_eq!(&delivery.dedup_key, key);
            }
            for incident in &mut batch.incidents {
                incident.lifecycle = "resolved".into();
            }
        }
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
        let notifier = culprit_workspace::notify::builtin_notifier();
        let cancellation = CancellationToken::new();
        let evaluate = async |transport: &RecordedTransport| {
            cfg.evaluate_with_credentials(
                batch,
                NotifyRunOptions::new(false, std::sync::Arc::new(culprit_portable_roster::builtin_roster())),
                &notifier,
                credentials,
                transport,
                &cancellation,
            )
            .await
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
            assert!(transport.calls()[4].url.expose_secret().ends_with("/issues/42/labels"));
            let next = evaluate(&transport).await.unwrap();
            assert!(next.warning.is_none());
            assert!(next.deliveries.iter().all(|delivery| delivery.sink == "webhook"));
            assert_eq!(transport.calls().len(), if webhook_status == 200 { 6 } else { 7 });
        }
    }
}
