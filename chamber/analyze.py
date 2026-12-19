"""Turns raw sandbox evidence into a verdict and a report.

Two layers, so the demo never dies on stage:
  1. rules  - simple checks that always work offline
  2. model  - an open model on Nosana reads the evidence and writes the verdict
If the model call fails, the rules verdict is used instead.
"""
import html
import json
import re
import time
from pathlib import Path

URGENT = re.compile(r"locked|suspend|verify|urgent|immediately|expire|within \d+ ?(hour|hr|min)|"
                    r"action required|unusual (activity|login)|confirm your|final notice", re.I)
BRANDS = re.compile(r"bank|paypal|singpass|singpost|dhl|ups|fedex|lazada|shopee|grab|iras|ica|"
                    r"police|netflix|apple|google|microsoft", re.I)
VERDICTS = ("SCAM", "SUSPICIOUS", "LIKELY_SAFE")
DEFAULT_ACTIONS = [
    "Do not enter any details on the page, and do not reply to the message.",
    "If you already entered details, change that password now and call the real company using the number on its official app or card.",
    "Report the message through the official scam-reporting channels in your country, for example ScamShield in Singapore.",
]

SYSTEM = (
    "Reasoning: low\n"
    "You are a scam analyst helping people in Singapore. You get a suspicious message and technical "
    "evidence collected by opening its link inside an isolated sandbox using FAKE credentials. "
    "Judge only from the evidence. If the link could not be opened, answer SUSPICIOUS, never LIKELY_SAFE. Reply with ONLY one JSON object, with no prose and no code fences, "
    "using exactly these keys: verdict (\"SCAM\", \"SUSPICIOUS\" or \"LIKELY_SAFE\"), risk_score "
    "(integer 0-100), scam_type (short string), impersonated_brand (string or null), tactics "
    "(array of up to 5 short strings), summary (max 2 sentences), what_to_do (array of 3 short actions)."
)


# ---------- layer 1: rules ----------
def rules_verdict(message, evidence):
    score, tactics = 0, []
    text = message + " " + " ".join(e.get("text", "") for e in evidence)
    for e in evidence:
        if e.get("error"):
            tactics.append(f"Link could not be fully opened ({e['error'][:60]})")
        if e.get("has_password_field"):
            score += 35
            tactics.append("Page asks for a password")
        if len(e.get("redirect_chain", [])) >= 2:
            score += 10
            tactics.append(f"{len(e['redirect_chain'])} redirects before the final page")
        if any(s.get("cross_domain") for s in e.get("submissions", [])):
            score += 25
            tactics.append("Form sends data to a different website than the one shown")
        if e.get("input_url", "").lower().startswith("http://"):
            score += 5
            tactics.append("Link is not encrypted (http)")
    if URGENT.search(text):
        score += 15
        tactics.append("Urgent or threatening language")
    if BRANDS.search(text) and any(e.get("has_password_field") for e in evidence):
        score += 10
        tactics.append("Brand or authority name combined with a login form")
    score = min(score, 100)
    verdict = "SCAM" if score >= 70 else "SUSPICIOUS" if score >= 40 else "LIKELY_SAFE"
    unreachable = all(e.get("error") and not e.get("final_url") for e in evidence)
    note = "Verdict from built-in rules only (the AI model was not used)."
    if unreachable:                      # "could not open it" must never read as "safe"
        verdict, score = "SUSPICIOUS", max(score, 50)
        note = ("We could not open the link (it may be down, or blocking sandboxes). "
                "Treat it as unsafe until proven otherwise.")
    return {"verdict": verdict, "risk_score": score, "scam_type": "credential phishing"
            if any(e.get("has_password_field") for e in evidence) else "unclear",
            "impersonated_brand": None, "tactics": tactics[:5],
            "summary": note,
            "what_to_do": DEFAULT_ACTIONS, "source": "rules"}


# ---------- layer 2: open model on Nosana ----------
def compact(e):
    return {"input_url": e.get("input_url"), "redirects": e.get("redirect_chain"),
            "final_url": e.get("final_url"), "title": e.get("title"),
            "page_text": (e.get("text") or "")[:800], "forms": e.get("forms"),
            "has_password_field": e.get("has_password_field"),
            "submissions": [{k: s.get(k) for k in ("action", "sent_to_host", "page_host", "cross_domain",
                                                  "status", "response_text")} for s in e.get("submissions", [])],
            "error": e.get("error")}


def extract_json(text):
    text = re.sub(r"```(?:json)?", "", text or "")
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("model did not return JSON")
    return json.loads(text[start:end + 1])


def clean_model_result(d):
    verdict = str(d.get("verdict", "")).upper().replace(" ", "_")
    if verdict not in VERDICTS:
        raise ValueError(f"bad verdict {verdict!r}")
    as_list = lambda v: [str(x) for x in v][:5] if isinstance(v, list) else ([str(v)] if v else [])
    return {"verdict": verdict, "risk_score": max(0, min(100, int(d.get("risk_score", 0)))),
            "scam_type": str(d.get("scam_type") or "unknown"),
            "impersonated_brand": d.get("impersonated_brand") or None,
            "tactics": as_list(d.get("tactics")), "summary": str(d.get("summary") or ""),
            "what_to_do": as_list(d.get("what_to_do")) or DEFAULT_ACTIONS, "source": "model"}


def model_verdict(message, evidence):
    from common import NOSANA_MODEL, need, nosana_client
    need("NOSANA_MODEL")
    user = "MESSAGE:\n" + message[:1500] + "\n\nEVIDENCE:\n" + json.dumps([compact(e) for e in evidence])[:6000]
    reply = nosana_client().chat.completions.create(
        model=NOSANA_MODEL, temperature=0.2, max_tokens=2000,
        messages=[{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}])
    result = clean_model_result(extract_json(reply.choices[0].message.content))
    if result["verdict"] == "LIKELY_SAFE" and all(e.get("error") and not e.get("final_url") for e in evidence):
        result["verdict"], result["risk_score"] = "SUSPICIOUS", max(result["risk_score"], 50)
        result["summary"] += " (The link could not be opened, so it is not treated as safe.)"
    return result


# ---------- reports ----------
def chain_text(e):
    urls = [h["from"] for h in e.get("redirect_chain", [])] + [e.get("final_url") or e.get("input_url", "")]
    return urls


def write_reports(outdir, message, evidence, result, rules):
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    for i, e in enumerate(evidence, 1):
        (outdir / f"evidence_{i}.json").write_text(json.dumps(e, indent=2), encoding="utf-8")

    md = [f"# Scam check: {result['verdict']} (risk {result['risk_score']}/100)", "",
          f"**Type:** {result['scam_type']}  ", f"**Impersonating:** {result['impersonated_brand'] or 'not clear'}  ",
          f"**Verdict by:** {'AI model on Nosana' if result['source'] == 'model' else 'built-in rules'}"
          f" (rules score: {rules['risk_score']})", "", result["summary"], "", "## Tactics spotted"]
    md += [f"- {t}" for t in result["tactics"]] or ["- none"]
    for i, e in enumerate(evidence, 1):
        md += ["", f"## Link {i}", "", "Path the link took:"]
        md += [f"{n}. {u}" for n, u in enumerate(chain_text(e), 1)]
        for s in e.get("submissions", []):
            md += ["", f"Fake credentials were sent to **{s['sent_to_host']}** "
                       f"({'a DIFFERENT site from the page' if s['cross_domain'] else 'same site as the page'}).",
                   f"Fields filled: {', '.join(s['values_sent'])}. Site replied: \"{s['response_text']}\""]
    md += ["", "## What to do"] + [f"- {a}" for a in result["what_to_do"]]
    (outdir / "report.md").write_text("\n".join(md), encoding="utf-8")

    color = {"SCAM": "#c8102e", "SUSPICIOUS": "#d98200", "LIKELY_SAFE": "#1a7f37"}[result["verdict"]]
    esc = html.escape
    body = [f'<div style="background:{color};color:#fff;padding:20px;border-radius:10px">'
            f'<h1 style="margin:0">{esc(result["verdict"].replace("_", " "))}</h1>'
            f'<p style="margin:6px 0 0">Risk {result["risk_score"]}/100 &middot; {esc(result["scam_type"])}'
            f' &middot; impersonating: {esc(result["impersonated_brand"] or "not clear")}</p></div>',
            f'<p>{esc(result["summary"])}</p>',
            "<h2>Tactics spotted</h2><ul>" + "".join(f"<li>{esc(t)}</li>" for t in result["tactics"]) + "</ul>"]
    for i, e in enumerate(evidence, 1):
        body.append(f"<h2>Link {i}: where it really goes</h2><ol>" +
                    "".join(f"<li><code>{esc(u)}</code></li>" for u in chain_text(e)) + "</ol>")
        for s in e.get("submissions", []):
            body.append(f"<p><b>Honeytoken test:</b> we typed fake details ({esc(', '.join(s['values_sent']))}) "
                        f"and they were sent to <code>{esc(s['sent_to_host'])}</code> "
                        f"({'a different site than the page showed' if s['cross_domain'] else 'the same site as the page'}). "
                        f"The site answered: &ldquo;{esc(s['response_text'])}&rdquo;</p>")
    body.append("<h2>What to do</h2><ul>" + "".join(f"<li>{esc(a)}</li>" for a in result["what_to_do"]) + "</ul>")
    body.append(f'<p style="color:#666;font-size:13px">No automated check can guarantee a link is safe. Verdict by: {"AI model on Nosana" if result["source"] == "model" else "built-in rules"}'
                f" &middot; rules score {rules['risk_score']} &middot; every link was opened in a throwaway Daytona sandbox &middot; {time.strftime('%Y-%m-%d %H:%M')}</p>")
    page = ('<!doctype html><meta charset="utf-8"><title>Scam check report</title>'
            '<body style="font-family:sans-serif;max-width:760px;margin:30px auto;padding:0 16px;line-height:1.5">'
            + "".join(body) + "</body>")
    (outdir / "report.html").write_text(page, encoding="utf-8")
    return outdir / "report.html"
