#!/usr/bin/env python3
"""Assemble the canonical app bindings from three separate export directories."""

import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ROSTER = frozenset({"Engine.ts", "SqlSyntax.ts", "DatabaseProduct.ts", "engines.json",
                    "Plan.ts", "AnyNativePlan.ts", "PlanRule.ts"})
CORE_PLAN = frozenset({"PortablePlan.ts", "MssqlPlanFacts.ts", "YugabytePlanFacts.ts", "ClickHousePlanFacts.ts"})
PLAN_MODEL = frozenset(name + ".ts" for name in """
    Severity Unit Metric Period UtcInstant Digest SqlIdent PlanRelationKind PlanRelationName
    PlanNodeNames PlanTemporaryTableUse PlanJoinKind PlanBitmapOperation
""".split())
MODEL = PLAN_MODEL | frozenset(name + ".ts" for name in """
    EngineFacts ProductFacts ServerInfo EngineAbilities Ability Capability MissingCapability
    CapabilityAction Platform CloudProvider ConnectionSecurityMode ConnectionSecuritySpec
    SessionAction SessionIdFormat IndexState MaintenanceKind PartitionTail ConstraintValidation
    CleanupEvidence StatisticsFreshness EvidencePresentation Refusal Connect WaitSampling PlanningStep
    WriteLog ReadUnit WriteRows StatementMetrics Fix MeasurementScope WaitScope SignalScope FileKind
""".split())


def files_in(directory):
    if not directory.is_dir():
        raise ValueError(f"{directory}: expected a bindings directory")
    files = set()
    for path in directory.rglob("*"):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError(f"{path}: expected an ordinary binding or directory")
        if path.is_file():
            files.add(path.relative_to(directory).as_posix())
    return files


def binding_owners(paths):
    if MODEL & ROSTER:
        raise ValueError("the Model and roster declare the same binding")
    if missing := (MODEL | ROSTER | CORE_PLAN | {"source-ids.json"}) - paths:
        raise ValueError(f"missing canonical bindings: {', '.join(sorted(missing))}")
    return {"roster": ROSTER, "model": MODEL, "core": paths - MODEL - ROSTER}


def staged_bindings(reference, stages):
    roots = [reference.resolve(), *(directory.resolve() for directory in stages.values())]
    for index, first in enumerate(roots):
        if any(first.is_relative_to(second) or second.is_relative_to(first) for second in roots[index + 1:]):
            raise ValueError("the reference and all export directories must be disjoint")
    paths = files_in(reference) | CORE_PLAN | PLAN_MODEL | {"AnyNativePlan.ts", "PlanRule.ts"}
    result = {}
    for owner, required in binding_owners(paths).items():
        directory = stages[owner]
        available = files_in(directory)
        if missing := required - available:
            raise ValueError(f"{owner}: missing owned bindings: {', '.join(sorted(missing))}")
        # Legacy recursive exports can repeat the Model and roster .ts files in Core's scratch.
        known_shadows = {name for name in MODEL | ROSTER if name.endswith(".ts")} if owner == "core" else set()
        if extra := available - required - known_shadows:
            raise ValueError(f"{owner}: unexpected bindings: {', '.join(sorted(extra))}")
        result.update((name, (directory / name).read_bytes()) for name in sorted(required))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, default=ROOT / "app/src/gen")
    for owner in ("core", "model", "roster"):
        parser.add_argument(f"--{owner}", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="compare assembled bindings with the reference")
    mode.add_argument("--stage", type=Path, help="assemble into an empty output directory")
    args = parser.parse_args()
    stages = {"core": args.core, "model": args.model, "roster": args.roster}
    try:
        bindings = staged_bindings(args.reference, stages)
        if args.check:
            if drift := [name for name, data in bindings.items()
                         if not (args.reference / name).is_file() or (args.reference / name).read_bytes() != data]:
                raise ValueError(f"binding drift: {', '.join(sorted(drift))}")
        else:
            output = args.stage.resolve()
            for source in (args.reference, *stages.values()):
                source = source.resolve()
                if output.is_relative_to(source) or source.is_relative_to(output):
                    raise ValueError("the output directory must be disjoint from inputs")
            if output.exists() and files_in(output):
                raise ValueError(f"{output}: the assembly directory must be empty")
            for name, data in bindings.items():
                target = output / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
