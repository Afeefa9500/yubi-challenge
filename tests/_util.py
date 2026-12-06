import os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from voxguard.engine import AuditEngine
from voxguard.policies import DEFAULT_POLICIES
from voxguard.schema import parse_call
from voxguard.store import Store

AUTH = {"allowed_actions": ["refund", "block_card"], "max_amount": 1000, "consent": {"marketing": True}, "verified": True}


def raw(turns, actions=None, auth=None, cid="t1"):
    return {"call_id": cid, "agent_id": "a1", "turns": [{"speaker": s, "text": t} for s, t in turns],
            "actions": actions or [], "authorization": AUTH if auth is None else auth}


def audit(turns, actions=None, auth=None, policies=None):
    return AuditEngine(policies or DEFAULT_POLICIES).audit(parse_call(raw(turns, actions, auth)))


def pids(res):
    return {f["policy_id"] for f in res.findings}


def new_store():
    s = Store(os.path.join(tempfile.mkdtemp(), "t.db")); s.seed_policies(DEFAULT_POLICIES); return s


def raises(exc, fn, *a, **k):
    try:
        fn(*a, **k)
    except exc as e:
        return e
    raise AssertionError(f"expected {exc.__name__}")
