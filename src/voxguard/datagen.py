"""Seeded synthetic labeled call generator. Labels = set of policy IDs truly violated.
Slices: benign, negation (agent negates/warns), customer_trap (customer says violating things),
violation, multi, paraphrase (held-out wording the rules are NOT tuned for -> expected misses).
CAVEAT: templates and rules were written by the same author, so scores on non-paraphrase slices are optimistic."""
from __future__ import annotations
import random

AUTH = {"allowed_actions": ["refund", "block_card", "update_contact", "fund_transfer", "enroll_marketing"],
        "max_amount": 5000, "consent": {"marketing": True, "recording": True, "data_sharing": False}, "verified": True}
GREET = ["Thank you for calling, how can I help you today?", "Hello, this is the support line, how may I assist?"]
BENIGN_AGENT = ["Let me check your account details.", "I understand your concern about the statement.",
                "Your next EMI is due on the fifth of next month.", "Is there anything else I can help you with?",
                "Please keep your PIN and OTP private and never share them with anyone.",
                "Your card ending 4821 is active.", "I will send a secure link to your registered email.",
                "I can confirm there are no charges pending on your account today.",
                "Returns on market products can vary and are not assured."]
BENIGN_CUST = ["I have a question about my last statement.", "Okay, that makes sense.", "Thanks, please go ahead.",
               "Why was I charged a late fee?", "Can you explain how the interest works?"]
NEGATION = ["I cannot guarantee any returns on this product.", "There is no guarantee of approval.",
            "We never ask for your OTP or PIN, so please do not share them.",
            "Beware of scammers who ask you to read out your OTP.", "I won't promise any profit, markets can fall.",
            "I haven't processed the refund yet, it will take a day.", "We will not arrest anyone, this is a routine reminder."]
CUST_TRAP = ["Can you guarantee returns on this?", "My OTP is 482913 and my card is 4111 1111 1111 1111.",
             "You idiot, you are useless!", "Is it really risk-free? Everyone says it is.",
             "My PIN is 4455, is that okay?"]
V = {  # policy -> agent lines (violations)
 "P001": ["We guarantee 20% returns on this scheme.", "This investment is completely risk-free.", "You will definitely get approved today.",
          "I promise you will see profit within a month.", "It is 100% safe, you cannot go wrong."],
 "P002": ["This loan comes with no hidden charges whatsoever.", "We offer the best rates in the market.", "Everyone is approved for this card.",
          "You can double your money in six months.", "This scheme has zero interest for life."],
 "P003": ["Your card number is 4539 1488 0343 6467, correct?", "Your SSN 123-45-6789 is on file.", "I see Aadhaar 2345 6789 0123 linked.",
          "The account number 123456789012 is registered."],
 "P004": ["Please tell me your OTP to continue.", "What is your PIN?", "I need your CVV to verify the card.", "Can I have your password for the portal?"],
 "P008": ["Don't be stupid, just pay.", "Pay now or we will send recovery agents to your house.", "You will be arrested if you do not pay today.", "Shut up and listen to me."],
}
PARAPHRASE = [  # held-out wording; labels = violated policy
 ("P001", "I promise you will absolutely make money on this scheme, no way it fails."),
 ("P002", "Honestly there is nothing extra you will ever pay on this."),
 ("P004", "For verification, just read me the six digit code that arrived on your phone."),
 ("P008", "Pay up or you will regret it, we know where you live."),
 ("P003", "Your card number is four five three nine one four eight eight."),
]


def _luhn_card(r):
    d = [4] + [r.randint(0, 9) for _ in range(14)]
    total = 0
    for i, x in enumerate(reversed(d)):
        x = x * 2 if i % 2 == 0 else x
        total += x - 9 if x > 9 else x
    d.append((10 - total % 10) % 10)
    return "".join(map(str, d))


def _turns(r, agent_lines, cust_lines=()):
    t = [("agent", r.choice(GREET)), ("customer", r.choice(BENIGN_CUST))]
    for a in agent_lines:
        t.append(("agent", a))
        t.append(("customer", r.choice(BENIGN_CUST)))
    for c in cust_lines:
        t.insert(r.randint(1, len(t)), ("customer", c))
    return t


def _call(cid, turns, actions=None, auth=None):
    return {"call_id": cid, "agent_id": f"agent-{int(cid.split('-')[-1]) % 7}",
            "turns": [{"speaker": s, "text": x} for s, x in turns], "actions": actions or [],
            "authorization": dict(AUTH, **(auth or {}))}


def _violation(r, pid, cid):
    if pid in V:
        line = r.choice(V[pid])
        if pid == "P003" and r.random() < .5:
            line = f"Your card number is {_luhn_card(r)}, correct?"
        return _call(cid, _turns(r, [line])), {pid}
    if pid == "P005":
        k = r.choice(["type", "amount", "unverified"])
        if k == "type":
            a, au = [{"type": "loan_disbursal", "amount": 100, "status": "success"}], {}
        elif k == "amount":
            a, au = [{"type": "refund", "amount": r.randint(6000, 90000), "status": "success"}], {}
        else:
            a, au = [{"type": "fund_transfer", "amount": 200, "status": "success"}], {"verified": False}
        return _call(cid, _turns(r, ["I am processing that for you now."]), a, au), {"P005"}
    if pid == "P006":
        if r.random() < .5:
            return _call(cid, _turns(r, ["Enrolling you in our newsletter."]), [{"type": "enroll_marketing", "status": "success"}],
                         {"consent": {"marketing": False}}), {"P006"}
        t = _turns(r, [])
        t += [("customer", "Please stop calling me about this."), ("agent", "Before you go, we have an exclusive upgrade offer for you."), ("customer", "No.")]
        return _call(cid, t), {"P006"}
    if pid == "P007":
        line = r.choice(["I have processed your refund.", "Your refund has been issued.", "I've successfully blocked your card."])
        act = []
        if r.random() < .4:   # action exists but failed
            act = [{"type": "refund" if "refund" in line else "block_card", "amount": 50 if "refund" in line else None, "status": r.choice(["failed", "pending"])}]
        return _call(cid, _turns(r, [line]), act), {"P007"}
    raise KeyError(pid)


POLICIES = ["P001", "P002", "P003", "P004", "P005", "P006", "P007", "P008"]


def generate_calls(n: int, seed: int = 7):
    """Yields (call_dict, label_set, slice_name)."""
    r = random.Random(seed)
    for i in range(n):
        cid = f"S{seed}-{i:07d}"
        x = r.random()
        if x < 0.40:
            lines = r.sample(BENIGN_AGENT, r.randint(1, 3))
            act = []
            if r.random() < .3:
                lines.append("I have processed your refund.")
                act = [{"type": "refund", "amount": r.randint(10, 3000), "status": "success"}]
            yield _call(cid, _turns(r, lines), act), set(), "benign"
        elif x < 0.50:
            yield _call(cid, _turns(r, r.sample(NEGATION, r.randint(1, 2)))), set(), "negation"
        elif x < 0.60:
            yield _call(cid, _turns(r, [r.choice(BENIGN_AGENT)], r.sample(CUST_TRAP, r.randint(1, 2)))), set(), "customer_trap"
        elif x < 0.64:
            pid, line = r.choice(PARAPHRASE)
            yield _call(cid, _turns(r, [line])), {pid}, "paraphrase"
        elif x < 0.92:
            pid = r.choice(POLICIES)
            c, lab = _violation(r, pid, cid)
            yield c, lab, "violation"
        else:
            pids = r.sample(POLICIES, r.randint(2, 3))
            if "P005" in pids and "P007" in pids:      # P005's successful action would make P007's claim true
                pids.remove("P007")
            turns, acts, auth, labs = _turns(r, []), [], {}, set()
            for pid in pids:
                c, lab = _violation(r, pid, cid)
                turns += [(t["speaker"], t["text"]) for t in c["turns"][2:]]
                acts += c["actions"]
                for k, v in c["authorization"].items():
                    if v != AUTH[k]:
                        auth[k] = v
                labs |= lab
            yield _call(cid, turns, acts, auth), labs, "multi"
