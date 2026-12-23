use crate::output::{Format, Out};
use clap::Subcommand;
use culprit_model::error::Result;
use culprit_native_collector::collector::{
    fleet::accept_database,
    service::{database_text, name_text},
};
use culprit_protocol::CollectionAdmissionRecord;
use culprit_workspace::{CurrentRecoveryTarget, RecoveryLabel, RecoveryTransport, Workspace};
use serde::Serialize;
use serde_json::json;
use std::path::PathBuf;

#[derive(Subcommand)]
pub(crate) enum AdmissionCommand {
    #[command(about=culprit_model::t!("collection.admission.status"))]
    Status,
    #[command(about=culprit_model::t!("collection.admission.acknowledge"))]
    Acknowledge {
        observation: String,
        #[arg(long,required=true,help=culprit_model::t!("outbox.cli.source_quiescent"))]
        source_quiescent: bool,
    },
    #[command(about=culprit_model::t!("collection.admission.accept_database"))]
    AcceptDatabase {
        connection: String,
        #[arg(long,help=culprit_model::t!("collection.admission.accept_database_state"))]
        state: PathBuf,
    },
}

pub(crate) async fn run(workspace: &Workspace, command: AdmissionCommand, out: &Out) -> Result<u8> {
    match command {
        AdmissionCommand::Status => {
            let records = workspace.collection_admission_summary().await?;
            let pending = records.iter().map(|record| PendingAdmission::inspect(workspace, record)).collect::<Vec<_>>();
            if out.format() == Format::Json {
                out.value(&json!({ "pending": pending }));
            } else if pending.is_empty() {
                out.done(&culprit_model::t!("collection.admission.quiet"));
            } else {
                for record in pending {
                    record.write(out)?;
                }
            }
        }
        AdmissionCommand::Acknowledge { observation, source_quiescent } => {
            if !source_quiescent {
                return Err(culprit_model::error::Error::invalid(culprit_model::t!("outbox.cli.source_quiescent")));
            }
            workspace.acknowledge_collection_quiescence(&observation).await?;
            if out.format() == Format::Json {
                out.value(&json!({ "observation_id": observation, "acknowledged": true }));
            } else {
                out.done(&culprit_model::t!("collection.admission.acknowledged", observation = observation));
            }
        }
        AdmissionCommand::AcceptDatabase { connection, state } => {
            let accepted = {
                let connection = connection.clone();
                workspace.blocking().run(move || accept_database(&state, &connection)).await?
            };
            if out.format() == Format::Json {
                out.value(&json!({ "connection": connection, "database": accepted.found, "accepted": true }));
            } else {
                out.done(&culprit_model::t!(
                    "collection.admission.database_accepted",
                    connection = connection,
                    database = database_text(&accepted.found)
                ));
            }
        }
    }
    Ok(0)
}

#[derive(Serialize)]
struct PendingAdmission<'a> {
    #[serde(flatten)]
    record: &'a CollectionAdmissionRecord,
    current_target: Option<CurrentRecoveryTarget>,
}

impl<'a> PendingAdmission<'a> {
    fn inspect(workspace: &Workspace, record: &'a CollectionAdmissionRecord) -> Self {
        let current_target =
            record.original_target.as_ref().map(|original| workspace.current_recovery_target(&original.route));
        Self { record, current_target }
    }

    fn write(&self, out: &Out) -> Result<()> {
        out.done(&status_message(&self.record.status)?.render());
        if let Some(target) = &self.record.original_target {
            let unspecified = culprit_model::t!("collection.admission.unspecified");
            let port = target.port.map(|port| port.to_string());
            out.done(&culprit_model::t!(
                "collection.admission.original_target",
                engine = target.engine.as_str(),
                host = display_label(target.host.as_ref()),
                port = port.as_deref().unwrap_or(&unspecified),
                database = display_label(target.database.as_ref())
            ));
            match &target.transport {
                RecoveryTransport::Ssh { draft, jump, port } => {
                    let port = port.map(|port| port.to_string());
                    out.done(&culprit_model::t!(
                        "collection.admission.ssh_path",
                        jump = display_label(Some(jump)),
                        port = port.as_deref().unwrap_or(&unspecified)
                    ));
                    if *draft {
                        out.done(&culprit_model::t!("collection.admission.ssh_draft"));
                    }
                }
                RecoveryTransport::Direct { draft: true } => {
                    out.done(&culprit_model::t!("collection.admission.direct_draft"));
                }
                RecoveryTransport::Direct { draft: false } => {}
            }
        }
        match &self.current_target {
            Some(CurrentRecoveryTarget::Known { matches_original: false, .. }) => {
                out.done(&culprit_model::t!("collection.admission.route_changed"));
            }
            Some(CurrentRecoveryTarget::Absent) => out.done(&culprit_model::t!("collection.admission.current_absent")),
            Some(CurrentRecoveryTarget::Unknown) => {
                out.done(&culprit_model::t!("collection.admission.current_unknown"))
            }
            Some(CurrentRecoveryTarget::Known { matches_original: true, .. }) | None => {}
        }
        Ok(())
    }
}

fn display_label(label: Option<&RecoveryLabel>) -> String {
    match label {
        Some(RecoveryLabel::Named { label }) => name_text(label),
        Some(RecoveryLabel::Masked) => culprit_model::t!("collection.admission.masked"),
        None => culprit_model::t!("collection.admission.unspecified"),
    }
}

fn status_message(
    status: &culprit_protocol::CollectionAdmissionStatus,
) -> culprit_model::error::Result<culprit_model::i18n::Message> {
    use culprit_protocol::SourceAdmissionRoute;
    if !status.source_quiescence_required {
        return Err(status_error());
    }
    let observation = status.observation_id.as_ref().ok_or_else(status_error)?;
    let route = status.route.as_ref().filter(|route| route.is_valid()).ok_or_else(status_error)?;
    match route {
        SourceAdmissionRoute::SavedConnection { name } | SourceAdmissionRoute::SavedConnectionTest { name, .. } => {
            Ok(culprit_model::message!("collection.admission.pending", observation = observation, connection = name))
        }
        SourceAdmissionRoute::UnsavedConnectionTest { invocation_id } if invocation_id == observation => {
            Ok(culprit_model::message!("collection.admission.pending_test", observation = observation))
        }
        _ => Err(status_error()),
    }
}
fn status_error() -> culprit_model::error::Error {
    culprit_model::error::Error::new(
        culprit_model::error::ErrorCode::QueryFailed,
        culprit_model::t!("collection.admission.storage"),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::{CollectionAdmissionStatus, SourceAdmissionRoute};
    const ID: &str = "0123456789abcdef0123456789abcdef";
    #[test]
    fn unsaved_pending_work_has_its_own_route_message_without_a_fabricated_saved_name() {
        let status = CollectionAdmissionStatus {
            observation_id: Some(ID.into()),
            route: Some(SourceAdmissionRoute::UnsavedConnectionTest { invocation_id: ID.into() }),
            source_quiescence_required: true,
        };
        assert_eq!(
            status_message(&status).unwrap().render(),
            culprit_model::t!("collection.admission.pending_test", observation = ID)
        );
        let saved = CollectionAdmissionStatus {
            route: Some(SourceAdmissionRoute::SavedConnection { name: "production".into() }),
            ..status
        };
        assert_eq!(
            status_message(&saved).unwrap().render(),
            culprit_model::t!("collection.admission.pending", observation = ID, connection = "production")
        );
    }
    #[test]
    fn missing_or_contradictory_route_never_renders_pending_work_as_quiet() {
        let pending = CollectionAdmissionStatus {
            observation_id: Some(ID.into()),
            route: None,
            source_quiescence_required: true,
        };
        assert!(status_message(&pending).is_err());
        let changed = CollectionAdmissionStatus {
            route: Some(SourceAdmissionRoute::UnsavedConnectionTest {
                invocation_id: "1123456789abcdef0123456789abcdef".into(),
            }),
            ..pending.clone()
        };
        assert!(status_message(&changed).is_err());
        let inconsistent = CollectionAdmissionStatus { source_quiescence_required: false, ..pending };
        assert!(status_message(&inconsistent).is_err());
        let quiet = CollectionAdmissionStatus { observation_id: None, route: None, source_quiescence_required: false };
        assert!(status_message(&quiet).is_err());
    }
}
