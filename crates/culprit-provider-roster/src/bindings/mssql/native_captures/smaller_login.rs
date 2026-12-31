//! The login that has rights on its own database only, as on Azure SQL Database. Whatever it doesn't get, somebody has to be
//! told which right is missing.
use super::{
    super::telemetry_routes::{recorded::sources, scheduled::capture},
    *,
};
use culprit_model::{Error, SourceState, StateSourceCoverage, coverage::MissingRight, error::SourceRefusal};
use culprit_mssql::rights::Platform;
use culprit_mssql_provider::{
    capture_recipes::DECLARED,
    native_test_support::{
        HeldRights, LoginChange, ON_ITS_DATABASE, OwnedSourceFixture, PageFixture, release_and_database,
    },
};
use culprit_protocol::SourceShutdown;
use std::collections::BTreeMap;

pub(super) struct SmallerLogin {
    pub binding: MssqlBinding,
    platform: &'static str,
}

/// `work` asks while the login of the fixture can read its database. The rights end before any assertion about the answers,
/// because the next test gets the same login.
pub(super) async fn with_smaller_login<T>(
    fixture: &OwnedSourceFixture,
    release: i64,
    work: impl AsyncFnOnce(&SmallerLogin) -> T,
) -> (T, Result<HeldRights>) {
    let login = fixture.limited_login().expect("the restricted login of the fixture");
    login.change(LoginChange::LetReadItsDatabase).await.unwrap();
    let held = login.held().await;
    let answer = work(&SmallerLogin::of(login.provider(), release)).await;
    login.change(LoginChange::TakeBackItsDatabase).await.unwrap();
    (answer, held)
}

/// Asks the question of a test again, while its trouble is still there.
pub(super) async fn tells_a_smaller_login(id: &str, administrator: &mut OwnedCaptures, whole: &Captured) -> Result<()> {
    let fixture = OwnedSourceFixture::open("culprit-smaller-login").await?;
    let [release, _] = release_and_database(&fixture.provider()).await?;
    let (told, held) =
        with_smaller_login(&fixture, release, async |login| Box::pin(login.is_told(id, administrator, whole)).await)
            .await;
    assert_eq!(held?, HeldRights::READS_ITS_DATABASE);
    told
}

impl SmallerLogin {
    /// In the database of a case about pages.
    pub async fn in_its_database(fixture: &PageFixture<'_>) -> Result<Self> {
        let [release, _] = release_and_database(&fixture.provider()?).await?;
        Ok(Self::of(fixture.for_the_smaller_login().await?, release))
    }

    fn of(provider: MssqlProvider, release: i64) -> Self {
        let platform = if release >= 16 { Platform::Since2022 } else { Platform::Before2022 }.name();
        Self { binding: MssqlBinding::bind(provider), platform }
    }

    /// The question that led to `whole`, once more.
    pub async fn is_told(&self, id: &str, administrator: &mut OwnedCaptures, whole: &Captured) -> Result<()> {
        let recipe = crate::mssql::recipes::declarations().into_iter().find(|recipe| recipe.id == id).unwrap();
        let request = whole.manifest.request.clone();
        let untold = Box::pin(self.untold(administrator, &recipe, request, whole.source()?)).await;
        if untold.is_empty() { Ok(()) } else { Err(Error::invalid(untold.join("\n"))) }
    }

    /// What this login isn't told about the question that an administrator just got `whole` for.
    pub async fn untold(
        &self,
        administrator: &mut OwnedCaptures,
        recipe: &RecipeDescriptor,
        request: CollectionRequest,
        whole: &CollectionDescription,
    ) -> Vec<String> {
        let id = &recipe.id;
        let partial = Box::pin(ask_as(&self.binding, recipe, &request)).await;
        let untold = untold(whole, &partial, self.platform);
        let mut gaps: Vec<_> =
            untold.into_iter().map(|gap| format!("{id} doesn't say which right is missing: {gap}")).collect();
        let silent = partial.as_ref().map(|partial| without_a_word(whole, partial)).unwrap_or_default();
        if !silent.is_empty() {
            // The rows can also have gone in the meantime. Then an administrator has none anymore either.
            let again = Box::pin(administrator.capture_request(request, &CancellationToken::new())).await.unwrap();
            let still = without_a_word(again.source().unwrap(), partial.as_ref().unwrap());
            let silent = silent.into_iter().filter(|source| still.contains(source));
            gaps.extend(silent.map(|source| format!("{id} has no rows of {source} and calls that complete")));
        }
        gaps
    }

    pub fn is_told_what_to_grant(&self, error: &Error) -> bool {
        names_what_to_grant(error, self.platform)
    }
}

/// Workspace puts the declared right into a refusal in the same way.
async fn ask_as(
    login: &MssqlBinding,
    recipe: &RecipeDescriptor,
    request: &CollectionRequest,
) -> Result<CollectionDescription> {
    let rights = DECLARED.iter().find(|read| recipe.id == read.id).unwrap().rights.named;
    let source = login.telemetry_source(TelemetryRequest::Ordinary(request))?;
    let mut source = culprit_read::with_declared_rights(source, rights);
    let answer = capture(source.as_mut(), request).await;
    assert_eq!(source.close().await, SourceShutdown::Quiescent, "{}", recipe.id);
    answer.map(|(description, _)| description)
}

/// What the login gets less than an administrator, wherever nobody is told what to do about it.
fn untold(whole: &CollectionDescription, answer: &Result<CollectionDescription>, platform: &str) -> Vec<String> {
    let partial = match answer {
        Ok(partial) => partial,
        Err(error) if names_what_to_grant(error, platform) => return Vec::new(),
        Err(error) => return vec![format!("{error:?}")],
    };
    let whole: BTreeMap<_, _> = sources(whole).into_iter().collect();
    let mut untold = Vec::new();
    for (source, coverage) in sources(partial) {
        let Some(coverage) = coverage else { continue };
        let before = whole.get(source).copied().flatten();
        let is_less = before.is_none_or(|before| {
            before.complete_scope && !coverage.complete_scope
                || before.state != SourceState::Unavailable && coverage.state == SourceState::Unavailable
        });
        let told = match &coverage.missing_right {
            Some(MissingRight::Named { rights }) => says_what_to_grant(rights, platform),
            Some(MissingRight::NotKnown) => false,
            None => !is_less,
        };
        if !told {
            untold.push(format!("{source}: {coverage:?}"));
        }
    }
    untold
}

/// The sources that have no rows for the login and call that complete, although an administrator has some.
fn without_a_word<'a>(whole: &CollectionDescription, partial: &'a CollectionDescription) -> Vec<&'a str> {
    let whole: BTreeMap<_, _> = sources(whole).into_iter().collect();
    let has_rows = |source: &str| whole.get(source).copied().flatten().is_some_and(|whole| whole.records > 0);
    let is_empty = |partial: &StateSourceCoverage| partial.complete_scope && partial.records == 0;
    sources(partial)
        .into_iter()
        .filter(|(source, partial)| partial.is_some_and(is_empty) && has_rows(source))
        .map(|(source, _)| source)
        .collect()
}

fn names_what_to_grant(error: &Error, platform: &str) -> bool {
    match error.diagnostic().and_then(|diagnostic| diagnostic.refusal.as_ref()) {
        Some(SourceRefusal::MissingRight { rights, .. }) => says_what_to_grant(rights, platform),
        _ => false,
    }
}

/// Whether one of them is for this server and the login doesn't have it yet. Its right to the state of its database covers
/// the two narrower ones that SQL Server 2022 made of it.
fn says_what_to_grant(rights: &[String], platform: &str) -> bool {
    let has = |right: &str| {
        ON_ITS_DATABASE.contains(&right) || right.starts_with("VIEW DATABASE ") && right.ends_with(" STATE")
    };
    rights.iter().any(|right| {
        let (right, platforms) = right.split_once(" (").unwrap_or((right, platform));
        platforms.contains(platform) && right.split(" + ").any(|right| !has(right))
    })
}

#[test]
fn only_a_right_that_changes_something_on_this_server_helps() {
    let says = |right: &str| says_what_to_grant(&[right.to_owned()], Platform::Since2022.name());
    assert!(says("VIEW SERVER PERFORMANCE STATE") && says("VIEW SERVER PERFORMANCE STATE (SQL Server 2022+)"));
    assert!(says("VIEW DATABASE STATE + VIEW DEFINITION"));
    assert!(!says("VIEW SERVER STATE (SQL Server 2012-2019)"), "that's the name on an older server");
    assert!(!says("VIEW DATABASE STATE") && !says("VIEW DATABASE PERFORMANCE STATE"), "it has that one");
}
