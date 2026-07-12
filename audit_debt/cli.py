from __future__ import annotations

import argparse
import json
from pathlib import Path

from .generate import ExperimentConfig
from .runner import run_experiment, verify_outputs


def _config_from_args(args: argparse.Namespace) -> ExperimentConfig:
    return ExperimentConfig(
        master_seed=args.seed,
        seeds=args.seeds,
        workflow_depths=tuple(args.depths),
        schema_drifts=tuple(args.drifts),
        irrelevant_evidence_volumes=tuple(args.irrelevant),
        missing_record_modes=tuple(args.missing_modes),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="openline-audit-debt")
    subparsers = parser.add_subparsers(dest="command", required=True)

    run = subparsers.add_parser("run", help="Run the matched audit experiment.")
    run.add_argument("--output", type=Path, default=Path("results"))
    run.add_argument("--seed", type=int, default=260712)
    run.add_argument("--seeds", type=int, default=8)
    run.add_argument("--depths", type=int, nargs="+", default=[8, 32, 128])
    run.add_argument("--drifts", type=int, nargs="+", default=[0, 1, 2])
    run.add_argument("--irrelevant", type=int, nargs="+", default=[0, 8, 32])
    run.add_argument("--missing-modes", nargs="+", default=["none", "random_one", "policy_relevant"])

    verify = subparsers.add_parser("verify", help="Verify hashes, matched evidence, hostile controls, and summary semantics.")
    verify.add_argument("--output", type=Path, default=Path("results"))
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "run":
        result = run_experiment(_config_from_args(args), args.output)
        print(json.dumps({"output": str(args.output), "summary": result["summary"]["claim_tests"]}, indent=2))
        return 0
    result = verify_outputs(args.output)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
