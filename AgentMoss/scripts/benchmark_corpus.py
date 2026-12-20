"""Select the shared JSON corpora for production and release benchmarks."""

from pathlib import Path


BASE_GROUPS = ("l1", "l2", "l3")
DIAGNOSTIC_SCOPES = ("l2/l2-only/", "l3/l3-only/")


def select_cases(cases_root: Path, sample: str) -> list[Path]:
    if sample == "bank":
        return sorted((cases_root / "scenario" / "bank").rglob("*.json"))

    groups = (*BASE_GROUPS, "scenario") if sample in ("all", "kpi") else BASE_GROUPS
    files = [path for group in groups for path in sorted((cases_root / group).rglob("*.json"))]
    if sample == "kpi":
        return [
            path for path in files
            if not path.relative_to(cases_root).as_posix().startswith(DIAGNOSTIC_SCOPES)
        ]
    return files
