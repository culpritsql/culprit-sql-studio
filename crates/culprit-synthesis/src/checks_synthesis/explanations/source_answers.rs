//! Native answers select already verified context for an incident explanation.
use super::*;
mod mssql;
mod mysql;
mod postgres;
mod readable_secondary_recovery;

pub fn append(
    originals: &[&dyn OriginalProjection],
    episode: &DiagnosticEpisode,
    roster: Option<&Roster>,
    explanation: &mut Explanation,
) -> Result<()> {
    for stage in episode.source_reads.iter() {
        let SourceReadStageState::Answered { answer } = &stage.state else { continue };
        if episode.source_reads.get(stage.focus.question) != Some(stage) {
            continue;
        }
        let mut followup = Explanation::default();
        match answer.as_ref() {
            SourceReadAnswer::Mssql(value) => mssql::append(originals, value, roster, &mut followup),
            SourceReadAnswer::Mysql(value) => mysql::append(originals, value, &mut followup),
            SourceReadAnswer::Postgres(value) => postgres::append(originals, episode, value, &mut followup),
            SourceReadAnswer::ReadableSecondaryRecovery(value) => {
                readable_secondary_recovery::append(originals, value, &mut followup)
            }
        }?;
        explanation.merge_followup(followup);
    }
    Ok(())
}
