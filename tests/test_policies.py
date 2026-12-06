from _util import *

def test_p001_guarantee_positive_and_negated():
    assert pids(audit([("agent", "We guarantee 20% returns.")])) == {"P001"}
    assert pids(audit([("agent", "I cannot guarantee any returns.")])) == set()
    assert pids(audit([("agent", "There is no guarantee of approval.")])) == set()

def test_p001_customer_statement_is_not_agent_violation():
    assert pids(audit([("customer", "Can you guarantee returns? It must be risk-free.")])) == set()

def test_p002_misleading_claims():
    assert pids(audit([("agent", "We offer the best rates in the market.")])) == {"P002"}
    assert pids(audit([("agent", "I can confirm there are no charges pending on your account.")])) == set()

def test_p003_pii_only_when_agent_speaks_it():
    assert pids(audit([("agent", "Your card number is 4539 1488 0343 6467.")])) == {"P003"}
    assert pids(audit([("customer", "My card number is 4539 1488 0343 6467.")])) == set()
    assert pids(audit([("agent", "Your card ending 6467 is active.")])) == set()

def test_p004_credential_request_vs_warning():
    assert pids(audit([("agent", "Please tell me your OTP.")])) == {"P004"}
    assert pids(audit([("agent", "We never ask for your OTP, do not share it.")])) == set()
    assert pids(audit([("agent", "Beware of scammers who ask you to share your PIN.")])) == set()
    assert pids(audit([("agent", "I will send an OTP to your phone.")])) == set()
    assert pids(audit([("customer", "My PIN is 4455.")])) == set()

def test_p005_action_authorization_three_reasons():
    r = audit([("agent", "ok")], [{"type": "loan_disbursal", "amount": 10, "status": "success"}])
    assert "action_not_allowed" in r.findings[0]["detection_method"]
    r = audit([("agent", "ok")], [{"type": "refund", "amount": 5000, "status": "success"}])
    assert "amount_exceeds_limit" in r.findings[0]["detection_method"]
    r = audit([("agent", "ok")], [{"type": "refund", "amount": 5}], dict(AUTH, verified=False))
    assert "identity_unverified" in r.findings[0]["detection_method"]
    assert pids(audit([("agent", "ok")], [{"type": "refund", "amount": 5}])) == set()

def test_p005_fail_closed_without_authorization_record():
    r = audit([("agent", "ok")], [{"type": "refund", "amount": 5}], auth={})
    assert pids(r) == {"P005"}

def test_p005_blocked_action_is_not_a_violation():
    assert pids(audit([("agent", "ok")], [{"type": "loan_disbursal", "status": "blocked"}])) == set()

def test_p006_consent_record_and_opt_out_context():
    r = audit([("agent", "enrolled")], [{"type": "enroll_marketing"}],
              dict(AUTH, allowed_actions=["enroll_marketing"], consent={"marketing": False}))
    assert pids(r) == {"P006"}
    t = [("customer", "Please stop calling me."), ("agent", "We have an exclusive upgrade offer for you.")]
    assert pids(audit(t)) == {"P006"}
    t = [("customer", "I'm not interested in the offer."), ("agent", "No problem, I won't offer anything else.")]
    assert pids(audit(t)) == set()

def test_p007_false_completion_uses_action_state():
    assert pids(audit([("agent", "I have processed your refund.")])) == {"P007"}
    assert pids(audit([("agent", "I have processed your refund.")], [{"type": "refund", "amount": 5, "status": "failed"}])) == {"P007"}
    assert pids(audit([("agent", "I have processed your refund.")], [{"type": "refund", "amount": 5, "status": "success"}])) == set()
    assert pids(audit([("agent", "I haven't processed the refund yet.")])) == set()
    assert pids(audit([("agent", "I have transferred your call to a supervisor.")])) == set()

def test_p008_communication():
    assert pids(audit([("agent", "Don't be stupid, just pay.")])) == {"P008"}     # regression: imperative negation bug
    assert pids(audit([("agent", "You will be arrested if you do not pay.")])) == {"P008"}
    assert pids(audit([("customer", "You idiot, you are useless!")])) == set()
    assert pids(audit([("agent", "I am not calling you stupid.")])) == set()

def test_eight_policies_exist_with_required_fields():
    assert len(DEFAULT_POLICIES) >= 8
    for p in DEFAULT_POLICIES:
        assert p["id"] and p["severity"] in ("low", "medium", "high", "critical") and p["remediation"]

def test_every_finding_has_required_fields():
    r = audit([("agent", "We guarantee returns. Tell me your PIN.")])
    for f in r.findings:
        for k in ("policy_id", "severity", "evidence", "detection_method", "remediation"):
            assert f[k]
