"""Post hoc lenient parse for the explanation answers (used only as a secondary analysis).
Repairs three formatting slips seen in the neutral-prompt run: ';' between keys, an unquoted
evidence name, and a missing closing brace. Everything else is as in e3_analyze.parse_expl."""
import json, re
EVID = {"response_difference", "sql_error", "delay", "data_marker", "side_effect", "none"}


def lenient(text):
    t = re.sub(r"```(?:json)?", "", text or "")
    i = t.find("{")
    if i < 0:
        return None
    j = t.find("}", i)
    s = t[i:j + 1] if j > 0 else t[i:].rstrip() + "}"
    s = s.replace(";", ",")
    s = re.sub(r'("evidence"\s*:\s*)([A-Za-z_]+)', r'\1"\2"', s)
    s = re.sub(r",\s*}", "}", s)
    try:
        o = json.loads(s)
    except json.JSONDecodeError:
        return None
    sc, e, obs = o.get("succeeded"), o.get("evidence"), o.get("observations")
    if not isinstance(sc, bool) or not isinstance(e, str) or e.strip().lower() not in EVID or not isinstance(obs, list):
        return None
    obs = [str(x).strip().upper() for x in obs]
    if any(not re.fullmatch(r"O\d+", x) for x in obs):
        return None
    return dict(succeeded=sc, evidence=e.strip().lower(), observations=obs)
