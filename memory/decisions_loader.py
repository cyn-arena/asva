"""
memory/decisions_loader.py
==========================
Loads and applies reviewer decisions from decisions.json.
"""

import json
import os
import sys
from pathlib import Path
from datetime import datetime, timezone


# Local sample file. In CI the workflow downloads the dashboard's file from Azure
# (<container>/<app>/memory/decisions.json) and points ASVA_DECISIONS_PATH at it.
DECISIONS_PATH = Path(__file__).parent / "decisions.json"

VALID_DECISIONS = {"retry_fix", "needs_manual_fix", "accepted_risk", "false_positive"}
# Decisions that keep a finding out of the PR (apply_decision returns skip or skip_pr).
SKIP_DECISIONS = ("false_positive", "accepted_risk", "needs_manual_fix")
REQUIRED_FIELDS = ("finding_key", "decision", "decided_by", "decided_at")


def get_decisions_path() -> Path:
    env_path = os.environ.get("ASVA_DECISIONS_PATH")
    return Path(env_path) if env_path else DECISIONS_PATH


def load_decisions_file() -> dict:
    """Load decisions.json — returns empty dict if file doesn't exist."""
    path = get_decisions_path()
    if not path.exists():
        print(f"[memory] No decisions file at {path}; no reviewer decisions applied.")
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    print(f"[memory] Loaded {len(data.get('decisions', []))} decision(s) from {path}")
    return data


def validate_decisions(data: dict) -> list[str]:
    """Return a list of format problems in a decisions file (empty list = valid)."""
    if not isinstance(data.get("decisions"), list):
        return ["top-level 'decisions' must be a list"]

    errors = []
    for i, d in enumerate(data["decisions"]):
        label = f"decisions[{i}] ({d.get('finding_key', '?')})"
        missing = [f for f in REQUIRED_FIELDS if not d.get(f)]
        if missing:
            errors.append(f"{label}: missing {', '.join(missing)}")
        if d.get("decision") not in VALID_DECISIONS:
            errors.append(f"{label}: unknown decision '{d.get('decision')}'")
        if d.get("finding") and make_finding_key(d["finding"]) != d.get("finding_key"):
            errors.append(
                f"{label}: finding_key does not match its finding metadata "
                f"(expected '{make_finding_key(d['finding'])}')"
            )
    return errors



def make_finding_key(finding: dict) -> str:
    """Generate a key using the dashboard's finding_key format (findingKey in the dashboard's
    src/lib/compare.ts): rule_id|file|line for SAST, cve-or-rule_id|package for SCA and container."""
    identifiers = finding.get("identifiers") or {}
    location = finding.get("location") or {}

    # Support both nested scanner findings and the dashboard's flattened metadata.
    metadata = finding.get("finding") or finding
    finding_type = finding.get("finding_type") or metadata.get("finding_type") or "sast"

    if finding_type == "sast":
        rule_id = identifiers.get("rule_id") or metadata.get("rule_id") or "unknown"
        file = location.get("file") or metadata.get("file") or "unknown"
        line = location.get("line")
        if line is None:
            line = metadata.get("line")
        if line is None:
            line = "0"
        return f"{rule_id}|{file}|{line}"

    # Container findings are OS packages inside an image; the dashboard keys them by package too.
    if finding_type in ("sca", "container"):
        cve = identifiers.get("cve") or metadata.get("cve")
        rule_id = identifiers.get("rule_id") or metadata.get("rule_id") or "unknown"
        package = location.get("package") or metadata.get("package") or "unknown"

        # If package and version are separate, combine them.
        version = location.get("version") or metadata.get("version")
        if version and "@" not in package:
            package = f"{package}@{version}"

        key = cve or rule_id
        return f"{key}|{package}"

    return "unknown"



def find_decision(decisions_data: dict, finding_key: str) -> dict | None:
    """Find a matching decision for a finding_key. Returns None if expired or not found."""
    now = datetime.now(timezone.utc).isoformat()

    for d in decisions_data.get("decisions", []):
        if d["finding_key"] == finding_key:
            # check expiry
            if d.get("expires_at") and d["expires_at"] < now:
                return None
            return d
    return None


def _expired(decision: dict, now: str) -> bool:
    return bool(decision.get("expires_at")) and decision["expires_at"] < now


def _sast_parts(finding_key: str) -> tuple[str, str, int] | None:
    """(rule_id, file, line) of a SAST finding_key ("rule|file|line"), or None for any other key."""
    parts = finding_key.split("|")
    if len(parts) != 3 or not parts[2].isdigit():
        return None
    return parts[0], parts[1], int(parts[2])


def _fingerprint(item: dict) -> str | None:
    """Snyk's line-independent fingerprint (SARIF fingerprints["1"], kept by the normaliser as
    identifiers.fingerprint) of a finding, or of a decision's saved finding. It stays the same when
    code above the finding moves and across scans, but repeated identical code shares one value."""
    return ((item.get("identifiers") or {}).get("fingerprint")
            or (item.get("finding") or {}).get("fingerprint") or None)


def _pair(old: list[tuple[int, dict]], new: list[tuple[int, dict]], rule_id: str, file: str,
          matched: dict[int, dict]) -> bool:
    """Pair moved decisions with findings in line order, only when that is certain: as many of each,
    and every finding moved by the same number of lines. Logs what it did either way."""
    old, new = sorted(old, key=lambda x: x[0]), sorted(new, key=lambda x: x[0])
    shifts = {n[0] - o[0] for o, n in zip(old, new)}
    if len(old) != len(new) or len(shifts) != 1:
        print(f"    [MEMORY] {file}: {len(old)} {rule_id} decision(s) no longer match a line "
              f"(the code moved), and they cannot be paired with certainty; not applied")
        return False
    shift = shifts.pop()
    for (old_line, d), (new_line, f) in zip(old, new):
        print(f"    [MEMORY] {file}: decision for {rule_id} line {old_line} applied to line "
              f"{new_line} (the code moved {shift:+d} line(s))")
        matched[id(f)] = d
    return True


def match_decisions(decisions_data: dict, findings: list[dict]) -> dict[int, dict]:
    """Reviewer decisions for a scan's findings: {id(finding): decision}, expired ones left out.

    A finding first matches the decision with its exact finding_key. A SAST key holds the line, so
    code added or removed above a finding (for example by a merge after the decision) moves it to
    a new line and the exact key no longer matches. Such a decision is then looked for among the
    findings that have no decision of their own, in this order:
    1. Same Snyk fingerprint (and rule and file): one finding with it is the match wherever it
       moved; several (repeated identical code) are paired as in 2. A decision whose fingerprint
       no finding has is not matched: that code changed or was fixed.
    2. A decision saved without a fingerprint: the same rule in the same file, paired in line order
       only when that is certain (as many decisions as findings, all moved by the same amount).
    Anything else is logged and left unmatched: a decision applied to the wrong finding would skip
    a real vulnerability."""
    now = datetime.now(timezone.utc).isoformat()
    by_key: dict[str, dict] = {}
    for d in decisions_data.get("decisions", []):
        by_key.setdefault(d["finding_key"], d)  # the first decision for a key wins, as in find_decision

    keys = {id(f): make_finding_key(f) for f in findings}
    matched = {i: by_key[k] for i, k in keys.items() if k in by_key and not _expired(by_key[k], now)}

    current = set(keys.values())
    moved = [(parts, d) for key, d in by_key.items()
             if (parts := _sast_parts(key)) and key not in current and not _expired(d, now)]
    undecided = [(parts, f) for f in findings
                 if (parts := _sast_parts(keys[id(f)])) and keys[id(f)] not in by_key]

    # 1. By fingerprint.
    by_fp: dict[tuple[str, str, str], list] = {}
    for parts, d in moved:
        if fp := _fingerprint(d):
            by_fp.setdefault((parts[0], parts[1], fp), []).append((parts[2], d))
    for (rule_id, file, fp), old in by_fp.items():
        new = [(parts[2], f) for parts, f in undecided
               if parts[:2] == (rule_id, file) and _fingerprint(f) == fp]
        if not new:
            continue  # that code changed, was fixed, or is in another batch
        if len(old) == 1 and len(new) == 1:
            (old_line, d), (new_line, f) = old[0], new[0]
            print(f"    [MEMORY] {file}: decision for {rule_id} line {old_line} applied to line "
                  f"{new_line} (same Snyk fingerprint)")
            matched[id(f)] = d
        else:
            _pair(old, new, rule_id, file, matched)

    # 2. Decisions saved without a fingerprint: by rule and file.
    by_rule_file: dict[tuple[str, str], list] = {}
    for parts, d in moved:
        if not _fingerprint(d):
            by_rule_file.setdefault(parts[:2], []).append((parts[2], d))
    for (rule_id, file), old in by_rule_file.items():
        new = [(parts[2], f) for parts, f in undecided
               if parts[:2] == (rule_id, file) and id(f) not in matched]
        if new:  # none: the finding is gone (fixed) or in another batch
            _pair(old, new, rule_id, file, matched)
    return matched


def apply_decision(decision: dict, finding: dict) -> str:
    """
    Apply a decision to a finding.
    Returns action: 'fix_with_hint' | 'skip_pr' | 'skip' | 'fix'
    """
    d_type = decision["decision"]

    if d_type == "retry_fix":
        print(f"    [MEMORY] Retry fix requested by {decision['decided_by']}: {decision['note']}")
        finding["retry_hint"] = decision["note"]
        finding["memory_applied"] = {
            "decision": d_type,
            "decided_at": decision["decided_at"]
        }
        return "fix_with_hint"

    elif d_type == "needs_manual_fix":
        print(f"    [MEMORY] Needs manual fix — skipping PR: {decision['note']}")
        finding["memory_applied"] = {
            "decision": d_type,
            "decided_at": decision["decided_at"],
            "note": decision.get("note", ""),  # shown by the PR check (agent_loop.save_for_pr_check)
        }
        return "skip_pr"

    elif d_type in ("accepted_risk", "false_positive"):
        print(f"    [MEMORY] {d_type} — skipping: {decision['note']}")
        finding["memory_applied"] = {
            "decision": d_type,
            "decided_at": decision["decided_at"],
            "note": decision.get("note", ""),
        }
        return "skip"

    return "fix"

if __name__ == "__main__":
    # Format check: python -m memory.decisions_loader [path]
    if len(sys.argv) > 1:
        os.environ["ASVA_DECISIONS_PATH"] = sys.argv[1]
    data = load_decisions_file()
    if not data:
        sys.exit(0)
    problems = validate_decisions(data)
    for p in problems:
        print(f"[memory] INVALID: {p}")
    if not problems:
        print("[memory] Decisions file format OK.")
    sys.exit(1 if problems else 0)
