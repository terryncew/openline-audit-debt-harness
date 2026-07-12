from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"


def run(command: list[str], *, cwd: Path = ROOT, env: dict[str, str] | None = None) -> dict[str, object]:
    completed = subprocess.run(command, cwd=cwd, text=True, capture_output=True, env=env)
    return {
        "command": [str(part) for part in command],
        "cwd": str(cwd),
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "passed": completed.returncode == 0,
    }


def write_report(steps: list[dict[str, object]], passed: bool) -> None:
    summary_path = RESULTS / "summary.json"
    report = {
        "schema": "openline-audit-debt-release-gate/0.1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "passed": passed,
        "steps": steps,
        "scientific_result": json.loads(summary_path.read_text(encoding="utf-8"))["claim_tests"] if summary_path.exists() else None,
        "boundary": "Release-gate success certifies repository mechanics, not the scientific claim.",
    }
    (ROOT / "RELEASE_GATE.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> int:
    steps: list[dict[str, object]] = []
    steps.append(run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]))
    if not steps[-1]["passed"]:
        write_report(steps, False)
        return 1

    with tempfile.TemporaryDirectory(prefix="audit-debt-release-") as temp_text:
        temp = Path(temp_text)
        site = temp / "site"
        unrelated = temp / "unrelated-cwd"
        site.mkdir()
        unrelated.mkdir()
        install_env = dict(os.environ)
        install_env["PIP_NO_INDEX"] = "1"
        install_env["PIP_NO_CACHE_DIR"] = "1"
        steps.append(
            run(
                [
                    sys.executable,
                    "-m",
                    "pip",
                    "install",
                    str(ROOT),
                    "--target",
                    str(site),
                    "--no-deps",
                    "--no-build-isolation",
                ],
                cwd=unrelated,
                env=install_env,
            )
        )
        runtime_env = dict(os.environ)
        runtime_env["PYTHONPATH"] = str(site)
        steps.append(
            run(
                [sys.executable, "-c", "import audit_debt; assert audit_debt.__version__ == '0.1.1'; print(audit_debt.__version__)"],
                cwd=unrelated,
                env=runtime_env,
            )
        )
        steps.append(
            run(
                [sys.executable, "-m", "audit_debt.cli", "run", "--output", str(RESULTS)],
                cwd=unrelated,
                env=runtime_env,
            )
        )
        steps.append(
            run(
                [sys.executable, "-m", "audit_debt.cli", "verify", "--output", str(RESULTS)],
                cwd=unrelated,
                env=runtime_env,
            )
        )

    passed = all(bool(step["passed"]) for step in steps)
    write_report(steps, passed)
    print(json.dumps({"passed": passed, "report": str(ROOT / "RELEASE_GATE.json")}, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
