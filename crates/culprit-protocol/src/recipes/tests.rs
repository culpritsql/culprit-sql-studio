use super::*;
use culprit_model::{ComponentVersion, EngineId, NativeIdentity, SharedResourceIdentity};

/// What a read of this ship brings. A question names the target that it asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
enum Log {
    Engine,
    Cargo,
    /// The ship writes it itself, so no read brings it.
    Own,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
struct Settled;

impl RecipeAccounting for Settled {
    fn settled_within(&self, _: &CollectionBudget) -> bool {
        true
    }
}

impl RecipeSelection for Log {
    type Request = CollectionSubject;
    type Scope = ();
    type Work = Settled;

    fn valid_selector(&self) -> bool {
        *self != Self::Unknown
    }
    fn is_local_output(&self) -> bool {
        *self == Self::Own
    }
    fn selected_subject<'a>(&self, request: &'a CollectionSubject) -> Option<&'a CollectionSubject> {
        Some(request)
    }
    fn permits_policy(&self, _: RecipePurpose) -> bool {
        true
    }
    fn accepts_execution(&self, (): &()) -> bool {
        true
    }
    fn measured_subject(&self, _: RecipePurpose, (): &()) -> Option<CollectionSubject> {
        None
    }
}

type Recipe = RecipeDescriptor<Log, (), Settled>;

const SERVER: RecipeSubject = RecipeSubject::Shared(SharedResourceKind::Instance);
const POOL: RecipeSubject = RecipeSubject::Shared(SharedResourceKind::Pool);
const DATABASE: RecipeSubject = RecipeSubject::Database;
const WHEN_ASKED: RecipeSubject = RecipeSubject::DatabaseWhenAsked;

fn recipe(id: &str, selector: Log, subjects: &[RecipeSubject]) -> Recipe {
    RecipeDescriptor {
        id: id.into(),
        version: 1,
        late_by_seconds: 0,
        purpose: RecipePurpose::Baseline,
        selector,
        subjects: subjects.to_vec(),
        budget: CollectionBudget::default(),
        admission: RecipeAdmission::Unqualified,
        keeps_seconds: None,
        uses: None,
    }
}

/// The same read, with the approval of the build that it comes in.
fn approved(recipe: Recipe) -> Recipe {
    let build = ComponentVersion { component: "ship".into(), version: Some("1".into()), revision: None };
    let policy = BuiltinRecipeSafety::for_recipe(&recipe, "ship.policy".into(), 1, build, "a".repeat(64));
    RecipeDescriptor { admission: RecipeAdmission::builtin(Some(policy)), ..recipe }
}

fn shared(kind: SharedResourceKind) -> CollectionSubject {
    let [namespace, native] = ["fleet", "7"].map(NativeIdentity::new);
    CollectionSubject::Shared {
        resource: SharedResourceIdentity { engine: EngineId::from_static("ship"), kind, namespace, native },
    }
}

/// A server has some things once, however many databases are on it. A collector that read them from each database would
/// ask the same server again and again, so there it waits until somebody asks.
#[test]
fn a_collector_reads_by_itself_only_what_is_scheduled_for_this_kind_of_target() {
    let targets = [CollectionSubject::Database, shared(SharedResourceKind::Instance), shared(SharedResourceKind::Pool)];
    let read_by_itself = |purpose, subjects: &[RecipeSubject]| {
        let recipe = Recipe { purpose, ..recipe("engine", Log::Engine, subjects) };
        targets.each_ref().map(|target| recipe.is_scheduled_for(target))
    };
    let baseline = |subjects: &[RecipeSubject]| read_by_itself(RecipePurpose::Baseline, subjects);
    assert_eq!(baseline(&[DATABASE]), [true, false, false]);
    assert_eq!(baseline(&[SERVER]), [false, true, false]);
    assert_eq!(baseline(&[DATABASE, POOL]), [true, false, true]);
    assert_eq!(baseline(&[WHEN_ASKED, SERVER]), [false, true, false], "each database would ask its server once more");
    assert_eq!(baseline(&[WHEN_ASKED]), [false; 3]);
    assert_eq!(
        read_by_itself(RecipePurpose::Investigation, &[DATABASE, SERVER, POOL]),
        [false; 3],
        "it needs a question"
    );
    let both = read_by_itself(RecipePurpose::Both, &[DATABASE, POOL]);
    assert_eq!(both, [true, false, true], "that a question may ask it too changes nothing");

    let when_asked = recipe("engine", Log::Engine, &[WHEN_ASKED, SERVER]);
    assert_eq!(
        targets.each_ref().map(|target| when_asked.accepts(target)),
        [true, true, false],
        "somebody may ask both"
    );
}

/// The build of a collector says what it may send without a measurement on this server. That holds for the schedule. The
/// approval of an investigation belongs to its question.
#[test]
fn a_schedule_sends_with_the_approval_of_its_build_only_what_has_one() {
    let baseline = recipe("engine", Log::Engine, &[DATABASE]);
    let question = Recipe { purpose: RecipePurpose::Investigation, ..baseline.clone() };
    let both = Recipe { purpose: RecipePurpose::Both, ..baseline.clone() };
    assert!(!baseline.is_approved_baseline(), "nobody approved it");
    assert!(!question.is_approved_baseline());
    let [baseline, question, both] = [baseline, question, both].map(approved);
    assert!(baseline.is_valid() && question.is_valid() && both.is_valid());
    assert!(baseline.is_approved_baseline() && both.is_approved_baseline());
    assert!(!question.is_approved_baseline(), "no schedule sends the answer to a question");
}

#[test]
fn a_read_that_lacks_one_part_of_its_declaration_is_none() {
    let whole = recipe("engine", Log::Engine, &[DATABASE, SERVER]);
    assert!(whole.is_valid());
    let too_many = [SERVER].repeat(MAX_SUBJECTS_PER_RECIPE + 1);
    let no_time = CollectionBudget { total_timeout_ms: 0, ..CollectionBudget::default() };
    for (lacks, recipe) in [
        ("a name", Recipe { id: String::new(), ..whole.clone() }),
        ("a version", Recipe { version: 0, ..whole.clone() }),
        ("something to read", Recipe { selector: Log::Unknown, ..whole.clone() }),
        ("a target", Recipe { subjects: vec![], ..whole.clone() }),
        ("an end of its targets", Recipe { subjects: too_many, ..whole.clone() }),
        ("one answer for a server", Recipe { subjects: vec![SERVER, DATABASE, SERVER], ..whole.clone() }),
        ("one answer for a database", Recipe { subjects: vec![DATABASE, WHEN_ASKED], ..whole.clone() }),
        ("time", Recipe { budget: no_time, ..whole.clone() }),
        ("the approval of this version", Recipe { version: 2, ..approved(whole.clone()) }),
    ] {
        assert!(!recipe.is_valid(), "a read without {lacks}");
    }
}

/// Whoever asks a target for something gets it from one read. Two of them could give two answers.
#[test]
fn a_catalog_has_one_read_for_each_thing_and_target() {
    let engine = recipe("engine", Log::Engine, &[DATABASE]);
    let with = |other: Recipe| recipe_catalog_is_valid(&[engine.clone(), other]);
    assert!(with(recipe("cargo", Log::Cargo, &[DATABASE])), "it brings something else");
    assert!(with(recipe("engine-of-a-server", Log::Engine, &[SERVER, POOL])), "it asks another target");
    assert!(!with(recipe("engine", Log::Cargo, &[DATABASE])), "nobody knows which of them has the name");
    assert!(!with(recipe("another", Log::Engine, &[SERVER, DATABASE])), "a database has two");
    assert!(!with(recipe("another", Log::Engine, &[WHEN_ASKED])), "somebody who asks a database has two");
    assert!(!with(recipe("own", Log::Own, &[DATABASE])), "no read brings what the ship writes itself");
    assert!(!with(recipe("", Log::Cargo, &[DATABASE])));
    let a_server_twice = [recipe("one", Log::Engine, &[SERVER]), recipe("two", Log::Engine, &[SERVER])];
    assert!(!recipe_catalog_is_valid(&a_server_twice));
}

#[test]
fn each_read_gets_its_own_rights_and_an_unknown_one_gets_none() {
    const NONE: &[DeclaredRight] = &[];
    const READS: [(&str, &[DeclaredRight]); 3] = [
        ("activity", &[DeclaredRight::everywhere("pg_read_all_stats")]),
        ("statistics", &[DeclaredRight::everywhere("SELECT")]),
        ("settings", NONE),
    ];
    for (recipe, rights) in READS.into_iter().chain([("stat", NONE), ("", NONE)]) {
        assert_eq!(rights_among(READS.into_iter(), recipe), rights, "{recipe}");
    }
}
