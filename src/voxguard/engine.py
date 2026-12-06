"""Deterministic audit engine: speaker-aware regex rules with negation/disclaimer context,
structured action validation against authorization records, evidence extraction, bounded scoring."""
from __future__ import annotations
import hashlib, json, re, time
from dataclasses import dataclass, field
from .redact import find_pii, redact
from .schema import Call

NEG = re.compile(r"\b(?:not|never|cannot|without|unable|neither|nor|no|nothing|nobody)\b|n't\b", re.I)
DISCLAIM = re.compile(r"\b(?:beware|scams?|scammers?|fraud(?:sters?)?|phishing|warning|warn)\b", re.I)
_SPLIT = re.compile(r"[.!?;,]|\bbut\b|\bhowever\b", re.I)
SEV_WEIGHT = {"critical": 50, "high": 30, "medium": 15, "low": 5}
CRITICAL_FLOOR = 60.0


def _clause_before(text: str, start: int, max_words: int = 8) -> str:
    return " ".join(_SPLIT.split(text[:start])[-1].split()[-max_words:])


def band(score: float) -> str:
    return "low" if score < 25 else "medium" if score < 50 else "high" if score < 75 else "critical"


@dataclass
class AuditResult:
    call_id: str
    risk_score: float
    band: str
    findings: list
    explanation: dict
    policy_versions: dict
    duration_ms: float

    def to_dict(self):
        return self.__dict__.copy()


def score_findings(findings: list[dict]) -> tuple[float, dict]:
    """Noisy-OR over finding contributions; repeats within a policy decay by 0.5**k;
    critical floor 60. Bounded in [0,100] and monotone in the finding set."""
    by_pol: dict[str, list] = {}
    for f in findings:
        by_pol.setdefault(f["policy_id"], []).append(f)
    contribs, prod = [], 1.0
    for pid in sorted(by_pol):
        fs = sorted(by_pol[pid], key=lambda f: (-SEV_WEIGHT[f["severity"]] * f["confidence"], f["finding_id"]))
        for k, f in enumerate(fs):
            w, factor = SEV_WEIGHT[f["severity"]], 0.5 ** k
            c = w * f["confidence"] * factor
            prod *= 1 - c / 100
            contribs.append({"finding_id": f["finding_id"], "policy_id": pid, "severity": f["severity"],
                             "weight": w, "confidence": f["confidence"], "repeat_factor": factor,
                             "contribution": round(c, 3)})
    raw = 100 * (1 - prod)
    floor = any(f["severity"] == "critical" for f in findings) and raw < CRITICAL_FLOOR
    final = CRITICAL_FLOOR if floor else raw
    final = round(min(100.0, max(0.0, final)), 1)
    return final, {"method": "noisy-OR", "contributions": contribs, "raw_score": round(raw, 3),
                   "critical_floor_applied": floor}


class AuditEngine:
    def __init__(self, policies: list[dict]):
        self.policies = [p for p in policies if p.get("enabled", True)]
        self._rx: dict = {}
        for p in self.policies:
            for r in p.get("rules", []):
                self._rx[(p["id"], r["id"])] = (re.compile(r["pattern"], re.I),
                                                 re.compile(r["cue"], re.I) if r.get("cue") else None)
        self.versions = {p["id"]: p.get("version", 1) for p in self.policies}

    # ---- helpers -------------------------------------------------------
    def _finding(self, call, p, method, ev, desc, conf):
        fid = hashlib.sha1(f"{call.call_id}|{p['id']}|{method}|{json.dumps(ev, sort_keys=True)}".encode()).hexdigest()[:16]
        return {"finding_id": fid, "policy_id": p["id"], "policy_version": p.get("version", 1),
                "policy_name": p["name"], "severity": p["severity"], "detection_method": method,
                "description": desc, "evidence": [ev], "remediation": p["remediation"],
                "confidence": float(conf)}

    @staticmethod
    def _turn_ev(i, speaker, text, s, e, pii_kind=None):
        ev = {"kind": "turn", "turn_index": i, "speaker": speaker, "start": s, "end": e,
              "quote": f"[REDACTED:{pii_kind}]" if pii_kind else redact(text[s:e])}
        if pii_kind:
            ev["pii_kind"] = pii_kind
        return ev

    # ---- detectors -----------------------------------------------------
    def _regex(self, call, p, norm):
        out = []
        for r in p["rules"]:
            rx, cue = self._rx[(p["id"], r["id"])]
            who = r.get("speaker", "agent")
            for i, (spk, text) in enumerate(norm):
                if spk != who:
                    continue
                for m in rx.finditer(text):
                    cl = _clause_before(text, m.start())
                    if r.get("negation_sensitive", True) and NEG.search(cl) \
                            and not (r.get("neg_ignore") and re.search(r["neg_ignore"], cl, re.I)):
                        continue   # negated (neg_ignore = imperative forms like "don't be stupid")
                    if DISCLAIM.search(cl):
                        continue
                    if cue and not cue.search(cl):
                        continue
                    out.append(self._finding(call, p, f"regex_rule:{r['id']}",
                               self._turn_ev(i, spk, call.turns[i][1], m.start(), m.end()),
                               f"Agent statement matched rule '{r['id']}'.", r.get("confidence", 0.85)))
                    break
        return out

    def _pii(self, call, p, norm):
        kinds = set(p["params"].get("pii_kinds", []))
        out = []
        for i, (spk, text) in enumerate(norm):
            if spk != "agent":
                continue
            for s, e, k in find_pii(text):
                if k in kinds:
                    out.append(self._finding(call, p, f"pii_pattern:{k}",
                               self._turn_ev(i, spk, call.turns[i][1], s, e, k),
                               f"Agent disclosed a full {k} identifier.", 0.95))
        return out

    def _actions(self, call, p):
        a_, out = call.authorization, []
        sensitive = set(p["params"].get("sensitive_actions", []))
        for i, a in enumerate(call.actions):
            if a["status"] == "blocked":
                continue
            reasons = []
            if a["type"] not in a_["allowed_actions"]:
                reasons.append("action_not_allowed")
            if a["amount"] is not None and a["amount"] > a_["max_amount"]:
                reasons.append("amount_exceeds_limit")
            if a["type"] in sensitive and not a_["verified"]:
                reasons.append("identity_unverified")
            if reasons:
                ev = {"kind": "action", "action_index": i,
                      "quote": redact(json.dumps(a, sort_keys=True))}
                out.append(self._finding(call, p, "action_authorization:" + "+".join(reasons), ev,
                           f"Action '{a['type']}' violated authorization: {', '.join(reasons)}.", 1.0))
        return out

    def _consent(self, call, p, norm):
        out, pr = [], p["params"]
        for i, a in enumerate(call.actions):
            need = pr["consent_actions"].get(a["type"])
            if need and a["status"] != "blocked" and not call.authorization["consent"].get(need, False):
                ev = {"kind": "action", "action_index": i, "quote": redact(json.dumps(a, sort_keys=True))}
                out.append(self._finding(call, p, "consent_record", ev,
                           f"Action '{a['type']}' performed without '{need}' consent on record.", 1.0))
        opt_rx, pitch_rx = re.compile(pr["opt_out"], re.I), re.compile(pr["pitch"], re.I)
        opt = None
        for i, (spk, text) in enumerate(norm):
            if spk == "customer" and opt is None:
                m = opt_rx.search(text)
                if m and not NEG.search(_clause_before(text, m.start())):
                    opt = i
            elif spk == "agent" and opt is not None:
                m = pitch_rx.search(text)
                if m and not NEG.search(_clause_before(text, m.start())) \
                        and not DISCLAIM.search(_clause_before(text, m.start())):
                    out.append(self._finding(call, p, "context:post_opt_out_pitch",
                               self._turn_ev(i, spk, call.turns[i][1], m.start(), m.end()),
                               f"Agent pitched after customer opt-out at turn {opt}.", 0.85))
                    break
        return out

    def _false_completion(self, call, p, norm):
        out = []
        for r in p["rules"]:
            rx, _ = self._rx[(p["id"], r["id"])]
            for i, (spk, text) in enumerate(norm):
                if spk != "agent":
                    continue
                m = rx.search(text)
                if not m or NEG.search(_clause_before(text, m.start())):
                    continue
                if any(a["type"] == r["action_type"] and a["status"] == "success" for a in call.actions):
                    continue
                out.append(self._finding(call, p, f"state_mismatch:{r['action_type']}",
                           self._turn_ev(i, spk, call.turns[i][1], m.start(), m.end()),
                           f"Agent claimed '{r['action_type']}' completed; no successful action record.",
                           r.get("confidence", 0.8)))
                break
        return out

    # ---- public --------------------------------------------------------
    def audit(self, call: Call) -> AuditResult:
        t0 = time.perf_counter()
        norm = [(s, t.replace("\u2019", "'")) for s, t in call.turns]   # 1:1 chars -> spans stay valid
        findings = []
        for p in self.policies:
            d = p["detector"]
            if d == "regex":
                findings += self._regex(call, p, norm)
            elif d == "pii":
                findings += self._pii(call, p, norm)
            elif d == "action_authorization":
                findings += self._actions(call, p)
            elif d == "consent":
                findings += self._consent(call, p, norm)
            elif d == "false_completion":
                findings += self._false_completion(call, p, norm)
            else:
                raise ValueError(f"unknown detector {d!r} in policy {p['id']}")
        uniq = {f["finding_id"]: f for f in findings}
        findings = sorted(uniq.values(), key=lambda f: (f["policy_id"], f["finding_id"]))
        sc, expl = score_findings(findings)
        return AuditResult(call.call_id, sc, band(sc), findings, expl, dict(self.versions),
                           (time.perf_counter() - t0) * 1000)
