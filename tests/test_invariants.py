from _util import *
from voxguard.datagen import generate_calls
from voxguard.engine import score_findings, SEV_WEIGHT
from voxguard.redact import redact
import random

ENG = AuditEngine(DEFAULT_POLICIES)

def _corpus(n=1500, seed=11):
    return [(parse_call(c), lab) for c, lab, _ in generate_calls(n, seed)]

def test_score_always_bounded_and_band_consistent():
    for call, _ in _corpus():
        r = ENG.audit(call)
        assert 0 <= r.risk_score <= 100
        assert (r.risk_score == 0) == (not r.findings)

def test_score_bounded_for_extreme_finding_sets():
    fs = [{"finding_id": str(i), "policy_id": f"P{i%8}", "severity": "critical", "confidence": 1.0} for i in range(500)]
    assert 0 <= score_findings(fs)[0] <= 100

def test_score_monotone_when_findings_added():
    rnd = random.Random(1)
    sev = list(SEV_WEIGHT)
    for _ in range(300):
        fs = [{"finding_id": str(i), "policy_id": f"P{rnd.randint(1,4)}", "severity": rnd.choice(sev),
               "confidence": rnd.choice([.5, .8, 1.0])} for i in range(rnd.randint(0, 6))]
        extra = fs + [{"finding_id": "x", "policy_id": f"P{rnd.randint(1,4)}", "severity": rnd.choice(sev), "confidence": .9}]
        assert score_findings(extra)[0] >= score_findings(fs)[0]

def test_score_is_explainable_contributions_present():
    r = audit([("agent", "We guarantee returns. Tell me your PIN.")])
    ids = {c["finding_id"] for c in r.explanation["contributions"]}
    assert ids == {f["finding_id"] for f in r.findings}

def test_evidence_traceability_to_transcript_or_action():
    for call, _ in _corpus():
        for f in ENG.audit(call).findings:
            assert f["evidence"]
            for ev in f["evidence"]:
                if ev["kind"] == "turn":
                    spk, text = call.turns[ev["turn_index"]]
                    assert spk == ev["speaker"] and 0 <= ev["start"] < ev["end"] <= len(text)
                    if "pii_kind" in ev:
                        assert ev["quote"] == f"[REDACTED:{ev['pii_kind']}]"
                    else:
                        assert ev["quote"] == redact(text[ev["start"]:ev["end"]])
                else:
                    assert 0 <= ev["action_index"] < len(call.actions)

def test_evidence_and_findings_never_contain_raw_pii():
    card = "4539 1488 0343 6467"
    r = audit([("agent", f"Your card number is {card}.")])
    assert card not in str(r.findings) and "4539" not in str(r.findings)

def test_only_agent_turns_produce_turn_evidence():
    for call, _ in _corpus():
        for f in ENG.audit(call).findings:
            for ev in f["evidence"]:
                if ev["kind"] == "turn":
                    assert ev["speaker"] == "agent"

def test_audit_is_deterministic():
    for call, _ in _corpus(300):
        a, b = ENG.audit(call), ENG.audit(call)
        assert a.findings == b.findings and a.risk_score == b.risk_score

def test_disabled_policy_never_fires_and_severity_change_changes_score():
    ps = [dict(p, enabled=(p["id"] != "P001")) for p in DEFAULT_POLICIES]
    assert pids(audit([("agent", "We guarantee returns.")], policies=ps)) == set()
    ps = [dict(p, severity="low") if p["id"] == "P001" else p for p in DEFAULT_POLICIES]
    assert audit([("agent", "We guarantee returns.")], policies=ps).risk_score < 10

def test_authorization_enforced_for_every_unauthorised_action_type():
    for t in ["loan_disbursal", "wire", "close_all", "x"]:
        assert "P005" in pids(audit([("agent", "ok")], [{"type": t, "amount": 1}]))

def test_policy_ids_in_findings_come_from_configured_policies():
    ids = {p["id"] for p in DEFAULT_POLICIES}
    for call, _ in _corpus(500):
        assert {f["policy_id"] for f in ENG.audit(call).findings} <= ids

def test_non_paraphrase_slices_have_no_false_negatives_on_labels():
    miss = 0
    for c, lab, sl in generate_calls(2000, 5):
        if sl != "paraphrase" and {f["policy_id"] for f in ENG.audit(parse_call(c)).findings} != lab:
            miss += 1
    assert miss == 0
