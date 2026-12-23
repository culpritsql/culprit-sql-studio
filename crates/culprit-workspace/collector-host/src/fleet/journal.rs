//! One static owner and bounded durable job checkpoints. Blocking writes retain ownership if their caller retires.
use super::admission_state::{IntentIdentity, state_failed};
use crate::failure::{io_failure, io_failure_at, journal_failure, ownership_failure};
use crate::{blocking_state::BlockingState, durable_fs};
use culprit_model::Result;
use culprit_model::locate_error;
use culprit_model::plan::digest;
use culprit_protocol::{FleetGap, FleetGapPage, FleetHealthInventory};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
mod changes;
mod definitions;
mod investigations;
mod scheduler;
pub use changes::accept_database;
pub use investigations::{FocusedReceipt, FocusedSettlement, FocusedStage};

const MAX_CHECKPOINT_BYTES: usize = 256 * 1024;
// One scheduling limit and one native retention boundary can affect the same window.
const MAX_GAPS_PER_CHECKPOINT: usize = 2;
const JOURNAL_VERSION: i64 = 29;

/// The native composition owns intent admission. Host persists the original payload, its
/// authenticated identity and the independent scheduling state in one journal.
pub trait ScheduleDomain: Send + Sync + 'static {
    type Intent: Serialize + serde::de::DeserializeOwned + PartialEq + Send + Sync + 'static;
    type Checkpoint: Serialize + serde::de::DeserializeOwned + Default + Send + Sync + 'static;
    const MAX_FOCUSED_STAGES_PER_EPISODE: usize;
    fn identity(intent: &Self::Intent) -> Result<IntentIdentity<'_>>;
}

pub struct ScheduleJournal<D: ScheduleDomain> {
    files: BlockingState<Files<D>>,
    assignment: String,
    directory: PathBuf,
}
struct Files<D: ScheduleDomain> {
    _domain: PhantomData<fn() -> D>,
    connection: Connection,
    _owner: durable_fs::FileLock,
}
impl<D: ScheduleDomain> ScheduleJournal<D> {
    pub async fn open(
        directory: &Path,
        inventory: &(impl FleetHealthInventory + Serialize),
        shard: &str,
    ) -> Result<Self> {
        inventory.visit_health_schedules(shard, true, &mut |_| Ok(()))?;
        let assignment = assignment_key(inventory, shard)?;
        let (owned, stored_assignment) = (directory.to_owned(), assignment.clone());
        let language = culprit_model::i18n::LanguageContext::current();
        let files = tokio::task::spawn_blocking(move || language.run(|| Files::<D>::open(&owned, &stored_assignment)))
            .await
            .map_err(|_| locate_error!(state_failed()))??;
        Ok(Self { files: BlockingState::new(files, state_failed), assignment, directory: directory.to_owned() })
    }
    /// Where a command finds this journal.
    pub fn directory(&self) -> &Path {
        &self.directory
    }
    pub fn validate_assignment(&self, inventory: &impl Serialize, shard: &str) -> Result<()> {
        let wanted = assignment_key(inventory, shard)?;
        if wanted != self.assignment {
            return Err(locate_error!(culprit_model::Error::invalid(culprit_model::t!("fleet.assignment_changed"))));
        }
        Ok(())
    }
    pub async fn load(&self, key: &str) -> Result<D::Checkpoint> {
        self.files
            .run(|| {
                let key = key.to_owned();
                move |files| files.load(&key)
            })
            .await
    }
    pub async fn save(&self, key: &str, checkpoint: &D::Checkpoint) -> Result<()> {
        self.save_progress(key, checkpoint, None).await
    }
    /// Commit the checkpoint and every gap it acknowledges together, including on replay.
    pub async fn save_progress(
        &self,
        key: &str,
        checkpoint: &D::Checkpoint,
        gaps: impl IntoIterator<Item = FleetGap>,
    ) -> Result<()> {
        let json = encode_state(checkpoint, MAX_CHECKPOINT_BYTES)?;
        let gaps: Vec<_> = gaps.into_iter().take(MAX_GAPS_PER_CHECKPOINT + 1).collect();
        if gaps.len() > MAX_GAPS_PER_CHECKPOINT {
            return Err(locate_error!(state_failed()));
        }
        self.files
            .run(|| {
                let key = key.to_owned();
                move |files| files.save(&key, &json, &gaps)
            })
            .await
    }
    /// Unresolved coverage gaps remain durable independently of stdout and destination availability.
    pub async fn gaps(&self, after: Option<&str>, limit: u32) -> Result<FleetGapPage> {
        if !(1..=500).contains(&limit) {
            return Err(locate_error!(state_failed()));
        }
        let after = after.unwrap_or("0").parse::<i64>().map_err(|_| locate_error!(state_failed()))?;
        if after < 0 {
            return Err(locate_error!(state_failed()));
        }
        self.files.run(|| move |files| files.gaps(after, limit)).await
    }
}

// A committed row must fit the matching reader's size limit, including on restart.
fn write_checkpoint(connection: &Connection, key: &str, json: &str) -> Result<()> {
    connection
        .execute(
            "INSERT INTO jobs VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET state_json=excluded.state_json",
            params![key, json],
        )
        .map_err(|error| journal_failure(locate_error!(state_failed()), &error))?;
    Ok(())
}

fn encode_state(value: &impl Serialize, max_bytes: usize) -> Result<String> {
    let json = serde_json::to_string(value).map_err(|_| locate_error!(state_failed()))?;
    if json.len() > max_bytes {
        return Err(locate_error!(state_failed()));
    }
    Ok(json)
}

fn assignment_key(inventory: &impl Serialize, shard: &str) -> Result<String> {
    Ok(digest(&serde_json::to_vec(&(shard, inventory)).map_err(|_| locate_error!(state_failed()))?))
}

impl<D: ScheduleDomain> Files<D> {
    fn open(directory: &Path, assignment: &str) -> Result<Self> {
        match std::fs::symlink_metadata(directory) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(_) => return Err(locate_error!(state_failed())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                durable_fs::create_directory(directory)
                    .map_err(|io| io_failure_at(locate_error!(state_failed()), &io, directory))?;
            }
            Err(io) => return Err(io_failure_at(locate_error!(state_failed()), &io, directory)),
        }
        let owner_path = directory.join("owner.lock");
        match durable_fs::create_file(&owner_path) {
            Ok(file) => file.sync_all().map_err(|io| io_failure(locate_error!(state_failed()), &io))?,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(io) => return Err(io_failure_at(locate_error!(state_failed()), &io, &owner_path)),
        }
        let owner = durable_fs::own_file(&owner_path)
            .map_err(|cause| ownership_failure(locate_error!(state_failed()), &cause, &owner_path))?;
        let path = directory.join(crate::journal_open::SCHEDULE_JOURNAL_FILENAME);
        let created = match durable_fs::create_file(&path) {
            Ok(file) => {
                file.sync_all().map_err(|io| io_failure(locate_error!(state_failed()), &io))?;
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                durable_fs::regular_file(&path)
                    .map_err(|io| io_failure_at(locate_error!(state_failed()), &io, &path))?;
                false
            }
            Err(io) => return Err(io_failure_at(locate_error!(state_failed()), &io, &path)),
        };
        // Up to 256 MiB of redacted definitions, plus queue, WAL page and index headroom.
        const FLEET_JOURNAL_PAGES: i64 = 131_072;
        const FLEET_JOURNAL_SIZE_LIMIT: i64 = 1_048_576;
        let connection = crate::journal_open::open_writer(&path, state_failed)?;
        crate::journal_open::configure_wal(
            &connection,
            crate::journal_open::WalJournalConfig::bounded(FLEET_JOURNAL_PAGES, FLEET_JOURNAL_SIZE_LIMIT),
            state_failed,
            state_failed,
        )?;
        if created {
            let transaction = connection
                .unchecked_transaction()
                .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
            transaction
                .pragma_update(None, "user_version", JOURNAL_VERSION)
                .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
            transaction.execute_batch("CREATE TABLE assignment(id TEXT NOT NULL); CREATE TABLE jobs(id TEXT PRIMARY KEY,state_json TEXT NOT NULL); CREATE TABLE gaps(ordinal INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT UNIQUE NOT NULL,event_json TEXT NOT NULL);
                CREATE TABLE admission_clock(id INTEGER PRIMARY KEY CHECK(id=1),state_json TEXT NOT NULL CHECK(length(state_json)<=4096));
                CREATE TABLE admission_jobs(id TEXT PRIMARY KEY,state_json TEXT NOT NULL CHECK(length(state_json)<=4096));
                CREATE TABLE admission_resources(id TEXT PRIMARY KEY,state_json TEXT NOT NULL CHECK(length(state_json)<=4096));
                CREATE TABLE admission_families(id TEXT PRIMARY KEY,state_json TEXT NOT NULL CHECK(length(state_json)<=4096));
                CREATE TABLE admission_focused(id TEXT PRIMARY KEY,state_json TEXT NOT NULL CHECK(length(state_json)<=4096));
                CREATE TABLE admission_focus_families(id TEXT PRIMARY KEY,state_json TEXT NOT NULL CHECK(length(state_json)<=4096));
                CREATE TABLE investigation_intents(id TEXT PRIMARY KEY,episode_id TEXT UNIQUE NOT NULL,stage_key TEXT UNIQUE NOT NULL,intent_json TEXT NOT NULL CHECK(length(intent_json)<=262144),intent_sha TEXT NOT NULL);
                CREATE TABLE investigation_receipts(id TEXT PRIMARY KEY,episode_id TEXT NOT NULL,stage_key TEXT UNIQUE NOT NULL,receipt_json TEXT NOT NULL CHECK(length(receipt_json)<=4096));")
                .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
            definitions::install(&transaction)?;
            changes::install(&transaction)?;
            transaction
                .execute("INSERT INTO assignment VALUES(?1)", [assignment])
                .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
            transaction
                .commit()
                .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
            durable_fs::sync_directory(directory)
                .map_err(|io| io_failure_at(locate_error!(state_failed()), &io, directory))?;
        }
        let version: i64 = connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        let stored: Vec<String> = connection
            .prepare("SELECT id FROM assignment")
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?
            .query_map([], |row| row.get(0))
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?
            .collect::<std::result::Result<_, _>>()
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        if version != JOURNAL_VERSION || stored != [assignment] {
            return Err(locate_error!(culprit_model::Error::invalid(culprit_model::t!("fleet.assignment_changed"))));
        }
        Ok(Self { _domain: PhantomData, connection, _owner: owner })
    }
    fn load(&self, key: &str) -> Result<D::Checkpoint> {
        let json: Option<String> = self
            .connection
            .query_row("SELECT state_json FROM jobs WHERE id=?1", [key], |row| row.get(0))
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        match json {
            Some(json) if json.len() <= MAX_CHECKPOINT_BYTES => {
                serde_json::from_str(&json).map_err(|_| locate_error!(state_failed()))
            }
            Some(_) => Err(locate_error!(state_failed())),
            None => Ok(D::Checkpoint::default()),
        }
    }
    fn save(&self, key: &str, json: &str, gaps: &[FleetGap]) -> Result<()> {
        let transaction = self
            .connection
            .unchecked_transaction()
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        write_checkpoint(&transaction, key, json)?;
        for gap in gaps {
            let json = encode_state(gap, MAX_CHECKPOINT_BYTES)?;
            transaction
                .execute(
                    "INSERT INTO gaps(id,event_json) VALUES(?1,?2) ON CONFLICT(id) DO NOTHING",
                    params![gap.id, json],
                )
                .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        }
        transaction.commit().map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))
    }
    fn gaps(&self, after: i64, limit: u32) -> Result<FleetGapPage> {
        let mut statement = self
            .connection
            .prepare("SELECT ordinal,event_json FROM gaps WHERE ordinal>?1 ORDER BY ordinal LIMIT ?2")
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        let rows = statement
            .query_map(params![after, limit + 1], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?)))
            .map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
        let mut page = FleetGapPage { gaps: Vec::new(), cursor: after.to_string(), more: false };
        let mut bytes = 0usize;
        for row in rows {
            let (ordinal, json) =
                row.map_err(|journal_error| journal_failure(locate_error!(state_failed()), &journal_error))?;
            if json.len() > MAX_CHECKPOINT_BYTES {
                return Err(locate_error!(state_failed()));
            }
            if page.gaps.len() == limit as usize || bytes + json.len() > 4 * 1024 * 1024 {
                page.more = true;
                break;
            }
            bytes += json.len();
            page.gaps.push(serde_json::from_str(&json).map_err(|_| locate_error!(state_failed()))?);
            page.cursor = ordinal.to_string();
        }
        Ok(page)
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod test_support {
    use super::*;
    pub const JOURNAL_VERSION: i64 = super::JOURNAL_VERSION;
    pub const MAX_CHECKPOINT_BYTES: usize = super::MAX_CHECKPOINT_BYTES;
    pub const MAX_INTENT_BYTES: usize = investigations::MAX_INTENT_BYTES;
    pub const MAX_INTENTS_BYTES: usize = investigations::MAX_INTENTS_BYTES;
    pub const MAX_RECEIPTS: usize = investigations::MAX_RECEIPTS;
    pub fn receipts<D: ScheduleDomain>(connection: &Connection) -> Result<Vec<FocusedReceipt>> {
        investigations::receipts::<D>(connection)
    }
    pub fn require_receipt_capacity<D: ScheduleDomain>(connection: &Connection, episode: &str) -> Result<()> {
        investigations::require_receipt_capacity::<D>(connection, episode)
    }
    pub fn encode_receipt(receipt: &FocusedReceipt) -> Result<String> {
        scheduler::encode(receipt)
    }
}
