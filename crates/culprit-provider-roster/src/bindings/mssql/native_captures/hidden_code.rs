//! What Live says of chains in which a session runs an encrypted procedure.
use super::{MssqlBinding, Result};
use crate::{Provider as _, ProviderReads as _, ScanSource as _};
use culprit_core::LiveState;
use culprit_model::{
    derived_diagnosis::DerivedParticipantRole as Role,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql_provider::native_test_support::{HiddenProcedures, OwnedSourceFixture};
use culprit_protocol::{
    activity::CodeContent,
    derived_diagnosis::{
        DerivedCase,
        participants::{DerivedParticipant, DerivedWaitBlocker},
    },
};
use std::collections::BTreeSet;

#[tokio::test]
#[ignore = "requires the owned SQL Server of the live jobs"]
async fn live_follows_a_chain_through_an_encrypted_procedure_and_to_one_at_its_head() {
    let fixture = OwnedSourceFixture::open("culprit-hidden-code").await.expect("the owned SQL Server");
    let scene = Box::pin(HiddenProcedures::prepare(&fixture)).await.unwrap();
    let live = Box::pin(live(&MssqlBinding::bind(fixture.provider()))).await;
    Box::pin(scene.end()).await.unwrap();
    let live = live.unwrap();

    let [holder, middle, last] = HiddenProcedures::IN_THE_MIDDLE;
    let case = case_of(&live, last);
    assert_eq!(edges(case), BTreeSet::from([(middle, holder), (last, middle)].map(named)));
    assert!(participant(case, holder).is(Role::HeadBlocker));
    runs_hidden_code(participant(case, middle), HiddenProcedures::WAITING);

    let [head, behind] = HiddenProcedures::AT_THE_HEAD;
    let case = case_of(&live, behind);
    assert_eq!(edges(case), BTreeSet::from([(behind, head)].map(named)));
    assert!(participant(case, head).is(Role::HeadBlocker));
    runs_hidden_code(participant(case, head), HiddenProcedures::HOLDING);
}

/// As Workspace reads it for the app, the CLI and the agents.
async fn live(provider: &MssqlBinding) -> Result<LiveState> {
    let profile = provider.engine().spec();
    let (mut live, _) = provider.live_with_database().await?;
    let locks = provider.lock_waits().await?.waits;
    live.blocking = culprit_core::blocking::analyze_in(profile, &live.sessions, &locks, &[]);
    live.finish_read(profile);
    Ok(live)
}

fn application(one: &DerivedParticipant) -> Option<&str> {
    one.client.as_ref()?.application.as_deref()
}

/// The answer about the chain in which this application waits.
fn case_of<'a>(live: &'a LiveState, waits: &str) -> &'a DerivedCase {
    let chains = &live.blocking.as_ref().expect("somebody waits").chains;
    let of_it = |case: &&DerivedCase| case.participants.entries.iter().any(|one| application(one) == Some(waits));
    let mut cases = chains.iter().filter_map(|chain| chain.case.as_deref()).filter(of_it);
    let (Some(case), None) = (cases.next(), cases.next()) else { panic!("not one answer with {waits}: {chains:#?}") };
    case
}

fn participant<'a>(case: &'a DerivedCase, its: &str) -> &'a DerivedParticipant {
    let entries = &case.participants.entries;
    entries.iter().find(|one| application(one) == Some(its)).unwrap_or_else(|| panic!("no {its}: {entries:#?}"))
}

/// Who waits for whom, by application.
fn edges(case: &DerivedCase) -> BTreeSet<(String, String)> {
    let of_id = |id: &str| {
        let one = case.participants.entries.iter().find(|one| one.id() == id);
        one.and_then(application).unwrap_or(id).to_owned()
    };
    let edges = case.participants.edges.iter().map(|edge| match &edge.blocker {
        DerivedWaitBlocker::Participant { id } => (of_id(&edge.waiter), of_id(id)),
        other => panic!("waits for {other:?}"),
    });
    edges.collect()
}

fn named((waiter, blocker): (&str, &str)) -> (String, String) {
    (waiter.into(), blocker.into())
}

/// Its login is there, and the procedure stands for the statement that nobody can show.
fn runs_hidden_code(one: &DerivedParticipant, procedure: &str) {
    assert!(one.client.as_ref().is_some_and(|client| client.user.is_some()), "{one:#?}");
    let hidden = one.statements.iter().map(|known| known.statement()).find_map(|statement| {
        let CodeContent::Module { name, .. } = &statement.code.as_ref()?.content else { return None };
        Some((name.as_deref(), &statement.sql))
    });
    let encrypted = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Encrypted };
    assert_eq!(hidden, Some((Some(procedure), &encrypted)), "{one:#?}");
}
