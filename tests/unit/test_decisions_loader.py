"""memory/decisions_loader.py -- finding keys must match the dashboard's (src/lib/compare.ts
findingKey in asva-web-prototype), or a reviewer's decision is silently never applied."""

from __future__ import annotations

import json

import pytest

from memory import decisions_loader
from memory.decisions_loader import apply_decision, find_decision, make_finding_key

pytestmark = pytest.mark.unit


def _finding(finding_type, identifiers, location):
    return {"finding_type": finding_type, "identifiers": identifiers, "location": location}


# Real normalised findings from the NodeGoat pipeline (fix_batches), trimmed to the keyed fields.
SAST = _finding("sast", {"rule_id": "javascript/Ssrf", "cve": None},
                {"file": "app/routes/research.js", "line": 16})
SCA = _finding("sca", {"cve": "CVE-2026-90711", "rule_id": "SNYK-JS-PROXYADDR-19812342"},
               {"file": "package.json", "line": None, "package": "proxy-addr@2.0.4"})
SCA_NO_CVE = _finding("sca", {"cve": None, "rule_id": "SNYK-JS-HANDLEBARS-534988"},
                      {"file": "package.json", "line": None, "package": "handlebars@4.0.5"})
CONTAINER = _finding("container", {"cve": "CVE-2026-8376", "rule_id": "SNYK-UBUNTU2004-PERL-16800832"},
                     {"kind": "os_package", "file": "docker-compose.yml", "line": None,
                      "package": "perl@5.30.0-9ubuntu0.5", "image_name": "mongo", "image_tag": "4.4"})


@pytest.mark.parametrize("finding, key", [
    (SAST, "javascript/Ssrf|app/routes/research.js|16"),
    (SCA, "CVE-2026-90711|proxy-addr@2.0.4"),
    (SCA_NO_CVE, "SNYK-JS-HANDLEBARS-534988|handlebars@4.0.5"),
    (CONTAINER, "CVE-2026-8376|perl@5.30.0-9ubuntu0.5"),
])
def test_keys_match_the_dashboard(finding, key):
    assert make_finding_key(finding) == key


def test_container_key_uses_package_not_image():
    # Container findings carry image_name/image_tag, not image/version; keying by image
    # gave "CVE-...|unknown", which no dashboard decision could ever match.
    assert "unknown" not in make_finding_key(CONTAINER)


def test_dashboard_flattened_metadata_gives_the_same_key():
    decision = {"finding": {"finding_type": "container", "cve": "CVE-2026-8376",
                            "rule_id": "SNYK-UBUNTU2004-PERL-16800832",
                            "package": "perl@5.30.0-9ubuntu0.5", "file": "docker-compose.yml"}}
    assert make_finding_key(decision["finding"]) == make_finding_key(CONTAINER)


def test_container_false_positive_is_applied(tmp_path, monkeypatch):
    path = tmp_path / "decisions.json"
    path.write_text(json.dumps({"decisions": [{
        "finding_key": "CVE-2026-8376|perl@5.30.0-9ubuntu0.5", "decision": "false_positive",
        "note": "perl is not reachable in this image", "decided_by": "reviewer",
        "decided_at": "2026-11-04T00:00:00Z", "expires_at": None}]}))
    monkeypatch.setenv("ASVA_DECISIONS_PATH", str(path))
    data = decisions_loader.load_decisions_file()
    decision = find_decision(data, make_finding_key(CONTAINER))
    assert decision is not None
    assert apply_decision(decision, dict(CONTAINER)) == "skip"


# ---- decisions whose SAST line moved (match_decisions) ----

def _sast(rule, file, line):
    return _finding("sast", {"rule_id": rule, "cve": None}, {"file": file, "line": line})


def _decisions(*keys, decision="false_positive", expires_at=None):
    return {"decisions": [{"finding_key": k, "decision": decision, "note": f"note for {k}",
                           "decided_by": "reviewer", "decided_at": "2026-11-20T00:00:00Z",
                           "expires_at": expires_at} for k in keys]}


CI, CONTRIB = "javascript/CodeInjection", "app/routes/contributions.js"


def test_an_exact_key_still_matches():
    f = _sast(CI, CONTRIB, 32)
    matched = decisions_loader.match_decisions(_decisions(f"{CI}|{CONTRIB}|32"), [f])
    assert matched[id(f)]["finding_key"] == f"{CI}|{CONTRIB}|32"


def test_a_decision_follows_its_finding_when_code_above_it_moves():
    # Decided at line 32; a merge added 2 lines above, so the scan now reports line 34.
    f = _sast(CI, CONTRIB, 34)
    matched = decisions_loader.match_decisions(_decisions(f"{CI}|{CONTRIB}|32"), [f])
    assert matched[id(f)]["finding_key"] == f"{CI}|{CONTRIB}|32"


def test_several_decisions_in_one_file_follow_their_findings_in_order():
    findings = [_sast(CI, CONTRIB, n) for n in (35, 36, 37)]
    data = _decisions(*(f"{CI}|{CONTRIB}|{n}" for n in (32, 33, 34)))
    matched = decisions_loader.match_decisions(data, findings)
    assert [matched[id(f)]["finding_key"].rsplit("|", 1)[1] for f in findings] == ["32", "33", "34"]


def test_a_moved_decision_is_not_guessed_when_other_findings_of_the_rule_have_none():
    # Only line 32 of 32/33/34 was decided; after the move there are 3 candidates and 1 decision.
    findings = [_sast(CI, CONTRIB, n) for n in (34, 35, 36)]
    assert decisions_loader.match_decisions(_decisions(f"{CI}|{CONTRIB}|32"), findings) == {}


def test_moved_decisions_are_not_paired_when_the_lines_moved_by_different_amounts():
    # Code was added between the findings, not above them: the pairing is not certain.
    findings = [_sast(CI, CONTRIB, 34), _sast(CI, CONTRIB, 40)]
    data = _decisions(f"{CI}|{CONTRIB}|32", f"{CI}|{CONTRIB}|33")
    assert decisions_loader.match_decisions(data, findings) == {}


def test_a_moved_decision_is_not_given_to_another_rule_or_file():
    other_rule = _sast("javascript/Sqli", CONTRIB, 34)
    other_file = _sast(CI, "app/routes/profile.js", 34)
    data = _decisions(f"{CI}|{CONTRIB}|32")
    assert decisions_loader.match_decisions(data, [other_rule, other_file]) == {}


def test_a_finding_with_its_own_exact_decision_is_not_paired_with_a_moved_one():
    exact, moved = _sast(CI, CONTRIB, 32), _sast(CI, CONTRIB, 40)
    data = _decisions(f"{CI}|{CONTRIB}|32", f"{CI}|{CONTRIB}|38")
    matched = decisions_loader.match_decisions(data, [exact, moved])
    assert matched[id(exact)]["finding_key"].endswith("|32")
    assert matched[id(moved)]["finding_key"].endswith("|38")


def test_an_expired_decision_is_not_applied_even_after_a_move():
    f = _sast(CI, CONTRIB, 34)
    data = _decisions(f"{CI}|{CONTRIB}|32", expires_at="2000-01-01T00:00:00Z")
    assert decisions_loader.match_decisions(data, [f]) == {}


def test_sca_decisions_still_match_by_package():
    matched = decisions_loader.match_decisions(_decisions("CVE-2026-90711|proxy-addr@2.0.4"), [SCA])
    assert id(SCA) in matched


def test_the_agent_skips_a_finding_whose_decided_line_moved(capsys):
    from agent import agent_loop
    moved = _sast(CI, CONTRIB, 34)
    entries = [{"path": CONTRIB, "fix_type": "code_change", "findings": [moved]}]
    kept, _ = agent_loop.apply_reviewer_memory(entries, _decisions(f"{CI}|{CONTRIB}|32"))
    assert kept == []
    assert moved["memory_applied"]["decision"] == "false_positive"
    assert "applied to line 34 (the code moved +2 line(s))" in capsys.readouterr().out


# ---- decisions that carry Snyk's line-independent fingerprint ----

def _fp_sast(rule, file, line, fp):
    f = _sast(rule, file, line)
    f["identifiers"]["fingerprint"] = fp
    return f


def _fp_decisions(*key_fps):
    data = _decisions(*(k for k, _ in key_fps))
    for d, (_, fp) in zip(data["decisions"], key_fps):
        d["finding"] = {"finding_type": "sast", "fingerprint": fp}
    return data


def test_a_fingerprint_finds_the_one_decided_finding_among_several_of_its_rule(capsys):
    # The case the rule-and-file fallback cannot do: only line 32 of 32/33/34 was decided.
    findings = [_fp_sast(CI, CONTRIB, 34, "fp-a"), _fp_sast(CI, CONTRIB, 35, "fp-b"),
                _fp_sast(CI, CONTRIB, 36, "fp-c")]
    matched = decisions_loader.match_decisions(_fp_decisions((f"{CI}|{CONTRIB}|32", "fp-a")), findings)
    assert list(matched) == [id(findings[0])]
    assert "line 32 applied to line 34 (same Snyk fingerprint)" in capsys.readouterr().out


def test_a_fingerprint_follows_a_finding_that_moved_by_a_different_amount_than_its_neighbours():
    findings = [_fp_sast(CI, CONTRIB, 34, "fp-a"), _fp_sast(CI, CONTRIB, 40, "fp-b")]
    data = _fp_decisions((f"{CI}|{CONTRIB}|32", "fp-a"), (f"{CI}|{CONTRIB}|33", "fp-b"))
    matched = decisions_loader.match_decisions(data, findings)
    assert matched[id(findings[0])]["finding_key"].endswith("|32")
    assert matched[id(findings[1])]["finding_key"].endswith("|33")


def test_repeated_identical_code_is_not_guessed_when_only_one_copy_was_decided():
    # Identical code shares one fingerprint, so it cannot tell the copies apart.
    findings = [_fp_sast(CI, CONTRIB, n, "fp-same") for n in (34, 35, 36)]
    data = _fp_decisions((f"{CI}|{CONTRIB}|32", "fp-same"))
    assert decisions_loader.match_decisions(data, findings) == {}


def test_repeated_identical_code_is_paired_when_every_copy_was_decided_and_moved_together():
    findings = [_fp_sast(CI, CONTRIB, n, "fp-same") for n in (35, 36)]
    data = _fp_decisions((f"{CI}|{CONTRIB}|32", "fp-same"), (f"{CI}|{CONTRIB}|33", "fp-same"))
    matched = decisions_loader.match_decisions(data, findings)
    assert [matched[id(f)]["finding_key"].rsplit("|", 1)[1] for f in findings] == ["32", "33"]


def test_a_decision_whose_fingerprint_is_gone_is_not_given_to_another_finding():
    # The decided code was changed or fixed; the one finding left is different code.
    other = _fp_sast(CI, CONTRIB, 34, "fp-other")
    data = _fp_decisions((f"{CI}|{CONTRIB}|32", "fp-decided"))
    assert decisions_loader.match_decisions(data, [other]) == {}


def test_a_decision_without_a_fingerprint_still_uses_the_rule_and_file_fallback():
    f = _fp_sast(CI, CONTRIB, 34, "fp-a")  # new scans carry a fingerprint, old decisions do not
    matched = decisions_loader.match_decisions(_decisions(f"{CI}|{CONTRIB}|32"), [f])
    assert id(f) in matched
