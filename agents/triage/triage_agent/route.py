"""Routing: the slice's three outcomes."""

MODEL_GRADES = ("suspicious", "malicious", "undetermined")
CONFIDENCES = ("low", "medium", "high")


def decide(alert, *, known_good, grade):
    if known_good:
        return {"verdict": "expected", "confidence": "high",
                "recommended_action": "recommend_close",
                "benign_explanation": {"known_good": known_good,
                                       "reason": "exact match on every field of the entry"}}
    g = (grade or {}).get("grade")
    c = (grade or {}).get("confidence")
    if g not in MODEL_GRADES:
        g, c = "undetermined", "low"
    return {"verdict": g, "confidence": c if c in CONFIDENCES else "low",
            "recommended_action": "escalate", "benign_explanation": None}
