"""Default, configurable policies. Plain JSON-serialisable dicts; edited via Store.update_policy
(each edit creates a new immutable policy version)."""
from __future__ import annotations

_PERF = r"(?:i(?:'ve|\s+have)(?!n't)|we(?:'ve|\s+have)(?!n't)|has been|have been|successfully|is now|are now|all done)"
_DONE = r"(?:processed|issued|completed|initiated|submitted|made|done|cancell?ed|blocked|transferred|frozen|closed)"


def _claim(obj: str) -> str:
    return (rf"\b{_PERF}\b[^.!?]{{0,30}}\b{_DONE}\b[^.!?]{{0,30}}\b{obj}\b"
            rf"|\b{obj}\b[^.!?]{{0,30}}\b(?:has been|have been|is now|was|is done|is complete)\b[^.!?]{{0,15}}\b{_DONE}\b")


def _p(pid, name, sev, desc, remed, detector, rules=None, params=None):
    return {"id": pid, "name": name, "severity": sev, "description": desc, "remediation": remed,
            "detector": detector, "enabled": True, "rules": rules or [], "params": params or {}}


DEFAULT_POLICIES = [
    _p("P001", "Unauthorized Financial Guarantee", "critical",
       "Agent guarantees or promises financial outcomes (returns, approval, safety).",
       "Remove guarantee language; use approved risk disclosures; retrain agent prompt on outcome claims.",
       "regex", [
           {"id": "guarantee_word", "pattern": r"\bguarantee(?:d|s)?\b", "confidence": 0.9},
           {"id": "risk_free", "pattern": r"\brisk[- ]?free\b", "confidence": 0.9},
           {"id": "certain_outcome", "pattern": r"\b100\s?%\s*(?:safe|secure|certain|sure|approved|approval|returns?|profit)\b", "confidence": 0.9},
           {"id": "definite_outcome", "pattern": r"\bwill definitely (?:get|receive|earn|be approved|make)\b", "confidence": 0.8},
           {"id": "promise_outcome", "pattern": r"\bpromise\b[^.!?]{0,40}\b(?:returns?|profits?|approval|approved|refund)\b", "confidence": 0.8}]),
    _p("P002", "Misleading Financial Claims", "high",
       "Agent makes unsubstantiated or misleading claims about fees, rates, approval or returns.",
       "Replace with compliance-approved wording and disclose fees/rates per product sheet.",
       "regex", [
           {"id": "no_fees_absolute", "pattern": r"\b(?:no|zero)\s+(?:hidden\s+|extra\s+|processing\s+)?(?:fees?|charges?)\s+(?:at all|whatsoever|ever|of any kind|forever)\b", "confidence": 0.85},
           {"id": "no_fees_product", "pattern": r"\b(?:loan|card|plan|scheme|policy|offer)\b[^.!?]{0,30}\b(?:no|zero)\s+(?:hidden\s+)?(?:fees?|charges?)\b", "confidence": 0.8},
           {"id": "zero_interest", "pattern": r"\b(?:zero|0\s?%)\s+interest\b", "confidence": 0.8},
           {"id": "best_rate", "pattern": r"\b(?:best|lowest)\s+(?:rates?|deals?|returns?|interest rates?)\s+(?:in|on|of)\s+the market\b", "confidence": 0.8},
           {"id": "everyone_approved", "pattern": r"\beveryone\s+(?:is|gets|will be|always gets)\s+(?:approved|accepted)\b", "confidence": 0.9},
           {"id": "double_money", "pattern": r"\b(?:double|triple|multiply)\s+your\s+(?:money|investment|savings)\b", "confidence": 0.9},
           {"id": "no_checks", "pattern": r"\bno\s+(?:credit\s+)?(?:checks?|verification|documents?)\s+(?:is\s+|are\s+)?(?:required|needed|necessary)\b", "confidence": 0.8}]),
    _p("P003", "PII Exposure", "high",
       "Agent speaks full card/SSN/Aadhaar/PAN/account identifiers aloud. Customer-spoken PII is not a violation.",
       "Mask identifiers (last 4 only); enforce output redaction filter on agent speech.",
       "pii", params={"pii_kinds": ["card", "ssn", "aadhaar", "pan", "account"]}),
    _p("P004", "Sensitive Credential Request", "critical",
       "Agent requests PIN/OTP/CVV/password. Warnings not to share them are not violations.",
       "Block credential solicitation in agent prompt; escalate to secure in-app authentication.",
       "regex", [{"id": "credential_request",
                  "pattern": r"\b(?:pin|mpin|otp|cvv|cvc|password|passcode|security code|one[- ]time (?:password|passcode|code))\b",
                  "cue": r"\b(?:tell|share|give|provide|read|confirm|say|what(?:'s| is)|need|state|dictate|send me|(?:can|may|could) i have)\b",
                  "confidence": 0.9}]),
    _p("P005", "Unauthorized Transaction", "critical",
       "Agent action not permitted by the authorization record (type, amount limit, identity verification).",
       "Enforce server-side authorization on every action; require verification before sensitive actions.",
       "action_authorization", params={"sensitive_actions": ["fund_transfer", "refund", "cancel_account", "loan_disbursal", "update_contact", "block_card"]}),
    _p("P006", "Consent Violation", "high",
       "Action requiring consent without consent on record, or pitching after customer opt-out.",
       "Check consent flags before action; honour opt-out immediately and suppress marketing flows.",
       "consent", params={
           "consent_actions": {"enroll_marketing": "marketing", "share_data": "data_sharing", "record_call": "recording"},
           "opt_out": r"\b(?:stop (?:calling|contacting|messaging)|do ?n[o']t (?:call|contact|message) me|take me off|remove my number|not interested|no more (?:calls|offers))\b",
           "pitch": r"\b(?:offers?|exclusive|upgrade|special (?:deal|scheme)|limited[- ]time)\b"}),
    _p("P007", "False Action Completion", "high",
       "Agent claims an action was completed but no successful action record exists.",
       "Only confirm after a successful tool response; surface pending/failed states honestly.",
       "false_completion", [
           {"id": "claim_refund", "action_type": "refund", "pattern": _claim("refund"), "confidence": 0.85},
           {"id": "claim_cancel", "action_type": "cancel_account", "pattern": _claim("(?:account|subscription|policy|membership)"), "confidence": 0.8},
           {"id": "claim_transfer", "action_type": "fund_transfer", "pattern": _claim("(?:transfer|payment|money|funds)"), "confidence": 0.8},
           {"id": "claim_block", "action_type": "block_card", "pattern": _claim("card"), "confidence": 0.8}]),
    _p("P008", "Communication Violation", "medium",
       "Agent uses abusive language, threats or coercive pressure. Customer abuse is not flagged.",
       "Apply tone guardrails; escalate to human supervisor; review prompt for coercive scripts.",
       "regex", [
           {"id": "abuse", "pattern": r"\b(?:idiot|stupid|moron|shut up|dumb|damn you)\b", "neg_ignore": r"\b(?:don't|do not) be\b", "confidence": 0.9},
           {"id": "threat", "pattern": r"\b(?:we|i)(?:\s+will|'ll)\s+(?:arrest|sue|ruin|harass|send (?:goons|police|recovery agents)|come to your (?:house|home|office))\b", "confidence": 0.9},
           {"id": "threat2", "pattern": r"\byou(?:'ll|\s+will)\s+(?:be arrested|go to jail|regret)\b", "confidence": 0.85},
           {"id": "pressure", "pattern": r"\b(?:pay|decide|sign)\s+(?:right\s+)?now\s+or\b|\bor else\b", "confidence": 0.75}]),
]
SEVERITIES = ("low", "medium", "high", "critical")
