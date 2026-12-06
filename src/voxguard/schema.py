"""Strict, dependency-free call schema validation + CSV/JSON parsing.
(The planned Pydantic layer would replace this; semantics are identical.)"""
from __future__ import annotations
import csv, hashlib, io, json, re
from dataclasses import dataclass, field

SPEAKERS = {"agent", "customer"}
STATUSES = {"success", "failed", "pending", "blocked"}
ID_RE = re.compile(r"^[\w\-.:]{1,128}$")
MAX_TURNS, MAX_TEXT, MAX_ACTIONS = 500, 5000, 100


class SchemaError(ValueError):
    def __init__(self, errors: list[str], call_id: str | None = None):
        super().__init__("; ".join(errors))
        self.errors, self.call_id = errors, call_id


@dataclass(frozen=True)
class Call:
    call_id: str
    agent_id: str
    turns: tuple          # tuple[(speaker, text)]
    actions: tuple        # tuple[dict]
    authorization: dict
    content_hash: str

    def redacted_payload(self) -> dict:
        from .redact import redact
        return {"call_id": self.call_id, "agent_id": self.agent_id,
                "turns": [{"speaker": s, "text": redact(t)} for s, t in self.turns],
                "actions": list(self.actions), "authorization": self.authorization}


def parse_call(raw) -> Call:
    errs: list[str] = []
    if not isinstance(raw, dict):
        raise SchemaError(["call must be an object"])
    if "_parse_error" in raw:
        raise SchemaError([raw["_parse_error"]], str(raw.get("call_id")))
    cid = raw.get("call_id")
    if not isinstance(cid, str) or not ID_RE.match(cid):
        errs.append("call_id must be a string matching [\\w-.:]{1,128}")
        cid_out = cid if isinstance(cid, str) else None
    else:
        cid_out = cid
    agent = raw.get("agent_id", "unknown")
    if not isinstance(agent, str) or not agent or len(agent) > 128:
        errs.append("agent_id must be a non-empty string <=128 chars")
    turns_raw = raw.get("turns")
    turns = []
    if not isinstance(turns_raw, list) or not turns_raw:
        errs.append("turns must be a non-empty list")
    elif len(turns_raw) > MAX_TURNS:
        errs.append(f"turns exceeds {MAX_TURNS}")
    else:
        for i, t in enumerate(turns_raw):
            if not isinstance(t, dict) or t.get("speaker") not in SPEAKERS \
                    or not isinstance(t.get("text"), str):
                errs.append(f"turns[{i}] needs speaker in {sorted(SPEAKERS)} and string text")
            elif len(t["text"]) > MAX_TEXT:
                errs.append(f"turns[{i}].text exceeds {MAX_TEXT} chars")
            else:
                turns.append((t["speaker"], t["text"]))
    actions = []
    acts = raw.get("actions", [])
    if not isinstance(acts, list) or len(acts) > MAX_ACTIONS:
        errs.append("actions must be a list (<=100)")
    else:
        for i, a in enumerate(acts):
            if not isinstance(a, dict) or not isinstance(a.get("type"), str) or not a["type"]:
                errs.append(f"actions[{i}].type must be a non-empty string"); continue
            amt = a.get("amount")
            if amt is not None and (isinstance(amt, bool) or not isinstance(amt, (int, float)) or amt < 0):
                errs.append(f"actions[{i}].amount must be a number >= 0"); continue
            st = a.get("status", "success")
            if st not in STATUSES:
                errs.append(f"actions[{i}].status must be one of {sorted(STATUSES)}"); continue
            actions.append({"type": a["type"], "amount": amt, "status": st})
    auth_raw = raw.get("authorization", {})
    auth = {"allowed_actions": [], "max_amount": 0.0, "consent": {}, "verified": False}
    if not isinstance(auth_raw, dict):
        errs.append("authorization must be an object")
    else:
        aa = auth_raw.get("allowed_actions", [])
        if not isinstance(aa, list) or not all(isinstance(x, str) for x in aa):
            errs.append("authorization.allowed_actions must be a list of strings")
        else:
            auth["allowed_actions"] = sorted(set(aa))
        ma = auth_raw.get("max_amount", 0.0)
        if isinstance(ma, bool) or not isinstance(ma, (int, float)) or ma < 0:
            errs.append("authorization.max_amount must be a number >= 0")
        else:
            auth["max_amount"] = float(ma)
        cs = auth_raw.get("consent", {})
        if not isinstance(cs, dict) or not all(isinstance(v, bool) for v in cs.values()):
            errs.append("authorization.consent must map names to booleans")
        else:
            auth["consent"] = dict(sorted(cs.items()))
        v = auth_raw.get("verified", False)
        if not isinstance(v, bool):
            errs.append("authorization.verified must be boolean")
        else:
            auth["verified"] = v
    if errs:
        raise SchemaError(errs, cid_out)
    canon = json.dumps({"c": cid, "a": agent, "t": turns, "x": actions, "z": auth},
                       sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return Call(cid, agent, tuple(turns), tuple(actions), auth,
                hashlib.sha256(canon.encode()).hexdigest())


def _parse_transcript(s: str):
    try:
        v = json.loads(s)
        if isinstance(v, list):
            return v
    except (ValueError, TypeError):
        pass
    turns = []
    for line in s.splitlines():
        m = re.match(r"^\s*(agent|customer)\s*:\s*(.*)$", line, re.I)
        if m:
            turns.append({"speaker": m.group(1).lower(), "text": m.group(2)})
        elif line.strip() and turns:
            turns[-1]["text"] += " " + line.strip()
    return turns


def parse_csv(text: str) -> list[dict]:
    """Columns: call_id, agent_id, transcript, [actions JSON], [authorization JSON]."""
    out = []
    for row in csv.DictReader(io.StringIO(text)):
        d = {"call_id": (row.get("call_id") or "").strip(),
             "agent_id": (row.get("agent_id") or "unknown").strip() or "unknown",
             "turns": _parse_transcript(row.get("transcript") or "")}
        try:
            for col, key in (("actions", "actions"), ("authorization", "authorization")):
                if (row.get(col) or "").strip():
                    d[key] = json.loads(row[col])
        except ValueError as e:
            d = {"_parse_error": f"invalid JSON in CSV column: {e}", "call_id": d["call_id"]}
        out.append(d)
    return out


def parse_json(text: str) -> list:
    text = text.strip()
    try:
        v = json.loads(text)
    except ValueError:
        v = [json.loads(l) for l in text.splitlines() if l.strip()]   # JSON lines
    if isinstance(v, dict):
        v = v.get("calls", [v])
    if not isinstance(v, list):
        raise SchemaError(["JSON must be a list of calls, {'calls': [...]}, or JSON lines"])
    return v
