"""The detonator. Runs INSIDE a throwaway sandbox, never on your own machine.

It opens a suspicious link like a victim's phone would, records every redirect,
finds login / payment forms, submits FAKE honeytoken data, and records where
that data was sent. Standard library only, so nothing needs installing.

Usage: python3 detonate.py URL [--out evidence.json] [--header "Name: value"]
"""
import argparse
import http.cookiejar
import json
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

UA = ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 "
      "(KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1")
MAX_BYTES = 400_000
TIMEOUT = 15


class Tracker(urllib.request.HTTPRedirectHandler):
    """Remembers every redirect hop in whichever list is currently `target`."""

    def __init__(self):
        self.target = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.target.append({"from": req.full_url, "status": code,
                            "to": urllib.parse.urljoin(req.full_url, newurl)})
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class PageParser(HTMLParser):
    """Pulls the title, visible text, forms and meta-refresh out of a page."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title, self.text, self.forms, self.refresh = "", [], [], None
        self._tag, self._skip, self._form = None, 0, None

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "title":
            self._tag = "title"
        elif tag == "form":
            self._form = {"action": a.get("action", ""),
                          "method": a.get("method", "get").lower(), "inputs": []}
            self.forms.append(self._form)
        elif tag in ("input", "textarea") and self._form is not None:
            self._form["inputs"].append({"name": a.get("name", ""),
                                         "type": a.get("type", "text").lower(),
                                         "value": a.get("value", "")})
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            m = re.search(r"url\s*=\s*['\"]?([^'\";]+)", a.get("content", ""), re.I)
            if m:
                self.refresh = m.group(1).strip()

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._skip = max(0, self._skip - 1)
        elif tag == "title":
            self._tag = None
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._tag == "title":
            self.title += data
        elif not self._skip and data.strip():
            self.text.append(data.strip())


def host(url):
    return urllib.parse.urlparse(url).hostname or ""


def has_word(name, words):
    return re.search(r"(?<![a-z])(?:%s)(?![a-z])" % "|".join(words), name) is not None


def fake_value(inp, token):
    """Decide what FAKE data to type into a form field."""
    kind, name = inp["type"], (inp["name"] or "").lower()
    if kind == "hidden":
        return inp["value"]
    if kind in ("submit", "button", "image", "reset", "file", "checkbox", "radio"):
        return None
    if kind == "password":
        return token["password"]
    if kind == "email" or re.search(r"mail|user|login|account|nric", name):
        return token["email"]
    if has_word(name, ["otp", "pin", "code", "token", "2fa"]):
        return "123456"
    if re.search(r"card|cvv|cvc", name):
        return "4242424242424242"      # a well-known test card number
    if has_word(name, ["phone", "mobile", "tel"]):
        return "81234567"
    return "test"


def fetch(opener, url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": UA, **(headers or {})})
    try:
        with opener.open(req, timeout=TIMEOUT) as r:
            charset = r.headers.get_content_charset() or "utf-8"
            return r.status, r.geturl(), r.read(MAX_BYTES).decode(charset, "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.geturl(), e.read(MAX_BYTES).decode("utf-8", "replace")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--out", default="evidence.json")
    ap.add_argument("--header", action="append", default=[])
    args = ap.parse_args()
    if not re.match(r"^https?://", args.url, re.I):
        raise SystemExit("Only http(s) links are allowed")

    headers = {}
    for h in args.header:
        k, _, v = h.partition(":")
        headers[k.strip()] = v.strip()

    tracker = Tracker()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), tracker)
    tid = secrets.token_hex(3)
    token = {"email": f"honeytoken.{tid}@example.com", "password": f"Fake-{tid}-Pass1!"}
    chain = []
    tracker.target = chain
    ev = {"input_url": args.url, "honeytoken": token, "redirect_chain": chain,
          "submissions": [], "forms": [], "has_password_field": False, "error": None,
          "started": time.strftime("%Y-%m-%d %H:%M:%S")}

    try:
        url = args.url
        for _ in range(4):                       # also follow <meta refresh> hops
            status, final, body = fetch(opener, url, headers=headers)
            page = PageParser()
            page.feed(body)
            if page.refresh:
                nxt = urllib.parse.urljoin(final, page.refresh)
                chain.append({"from": final, "status": status, "to": nxt, "via": "meta-refresh"})
                url = nxt
                continue
            break
        ev.update(final_url=final, status=status, title=page.title.strip(),
                  text=" ".join(page.text)[:1500])
        for f in page.forms:
            ev["forms"].append({"action": urllib.parse.urljoin(final, f["action"] or final),
                                "method": f["method"],
                                "fields": [i["name"] or i["type"] for i in f["inputs"]]})
        ev["has_password_field"] = any(i["type"] == "password"
                                       for f in page.forms for i in f["inputs"])

        target = next((f for f in page.forms if any(i["type"] == "password" for i in f["inputs"])), None)
        if target is None:
            target = next((f for f in page.forms
                           if any(i["type"] in ("text", "email", "tel") for i in f["inputs"])), None)
        if target:
            post_chain = []
            tracker.target = post_chain
            action = urllib.parse.urljoin(final, target["action"] or final)
            sent = {}
            for i in target["inputs"]:
                if i["name"]:
                    v = fake_value(i, token)
                    if v is not None:
                        sent[i["name"]] = v
            enc = urllib.parse.urlencode(sent)
            if target["method"] == "post":
                s2, f2, b2 = fetch(opener, action, data=enc.encode(), headers={
                    **headers, "Content-Type": "application/x-www-form-urlencoded"})
            else:
                s2, f2, b2 = fetch(opener, action + ("&" if "?" in action else "?") + enc,
                                   headers=headers)
            p2 = PageParser()
            p2.feed(b2)
            ev["submissions"].append({
                "action": action, "method": target["method"], "values_sent": sent,
                "sent_to_host": host(action), "page_host": host(final),
                "cross_domain": host(action) != host(final),
                "status": s2, "landed_url": f2, "redirects": post_chain,
                "response_text": " ".join(p2.text)[:300]})
    except Exception as e:                       # keep the evidence even if it fails midway
        ev["error"] = f"{type(e).__name__}: {e}"

    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(ev, f, indent=2)
    print(f"[detonate] hops={len(chain)} password_form={ev['has_password_field']} "
          f"submitted={len(ev['submissions'])} error={ev['error']}")


if __name__ == "__main__":
    main()
