//! What waits for a diagnosis that is done. Each piece reads its capture again, so only one of them is done at a time.
use super::transition::{Refused, report};
use super::*;
use crate::collector::outbox::{
    Files,
    repository::{CaptureTx, JournalRead},
};
use culprit_collector::failing::{Failed, Stage, is_its_own};
use std::sync::Arc;

pub(super) trait Waiting: Clone + Send + Sync + 'static {
    const STAGE: Stage;

    /// The first one of a database that isn't `resting`.
    fn next(conn: &JournalRead<'_>, resting: &[String]) -> Result<Option<Self>>;

    /// Its name, for whoever keeps what failed.
    fn piece(&self) -> String;

    fn connection(&self) -> &str;

    /// The capture that it reads again.
    fn observation_id(&self) -> &str;

    /// Takes the piece from the queue too, and says which changes broke a rule.
    fn work(&self, files: &mut Files, policies: &DiagnosticPolicies, analyzed_at: &str) -> Result<Vec<Refused>>;

    /// Takes it from the queue after its last try.
    fn give_up(&self, tx: &CaptureTx<'_>) -> Result<()>;
}

/// False when nothing waits. A piece that fails holds up the later ones of its database, and no others.
pub(super) async fn do_next<W: Waiting>(outbox: &mut Outbox, policies: &Arc<DiagnosticPolicies>) -> Result<bool> {
    let resting = outbox.records().waiting_groups(W::STAGE);
    let undiagnosed = outbox.returning().undiagnosed();
    let find = move |files: &mut Files| {
        files.finish_leftovers()?;
        next::<W>(files, resting, &undiagnosed)
    };
    let Some(waiting) = outbox.files.run(|| find).await? else { return Ok(false) };
    let (piece, connection) = (waiting.piece(), waiting.connection().to_owned());
    let (next, policies) = (waiting.clone(), policies.clone());
    let at = culprit_collector::clock::now().to_rfc3339();
    match outbox.files.run(|| move |files| next.work(files, &policies, &at)).await {
        Ok(refused) => {
            for change in refused {
                report(outbox, Some(change));
            }
            outbox.records().went_well(W::STAGE, &piece).await?;
        }
        Err(error) if is_its_own(&error) => {
            let failed =
                Failed { connection: Some(&connection), group: Some(&connection), ..Failed::new(W::STAGE, &piece) };
            if outbox.records().failed(failed, &error).await?.is_given_up() {
                let give_up = move |files: &mut Files| files.journal.with_accounted_tx(|tx| waiting.give_up(tx));
                outbox.files.run(|| give_up).await?;
            }
        }
        Err(error) => return Err(error),
    }
    Ok(true)
}

/// The incidents of a database go on from its last diagnosis, so without that everything about them waits.
fn next<W: Waiting>(files: &Files, mut resting: Vec<String>, undiagnosed: &[String]) -> Result<Option<W>> {
    loop {
        let Some(waiting) = files.journal.with_conn(|conn| W::next(conn, &resting))? else { return Ok(None) };
        let target = files.diagnostic_source(waiting.observation_id()).and_then(|source| source.target.telemetry_id());
        // Nobody knows whose it is if this fails. Then its own turn says so.
        if !target.is_ok_and(|target| undiagnosed.contains(&target)) {
            return Ok(Some(waiting));
        }
        resting.push(waiting.connection().to_owned());
    }
}
