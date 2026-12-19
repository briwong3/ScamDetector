"""Step 7 (the main app): the Scam Detonation Chamber.

Give it a suspicious message or link. Every link is opened inside a throwaway Daytona
sandbox, tested with FAKE credentials, and judged by an open model on Nosana.
Your own machine never touches the scam link.

Run:  python 07_scam_chamber.py "Your account is locked, verify now: https://..."
Test without any credits (localhost fake site only):
      python 07_scam_chamber.py "http://127.0.0.1:3000/go" --local --no-model
"""
import argparse
import concurrent.futures as cf
import json
import pathlib
import re
import shlex
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlparse

from chamber.analyze import model_verdict, rules_verdict, write_reports

ROOT = pathlib.Path(__file__).parent
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)
DIR = "/tmp/chamber"


def preview_headers(url):
    """Headers needed to reach the fake site from 06_fake_phish_site.py (nothing for other links)."""
    state = ROOT / ".chamber_state.json"
    if state.exists():
        s = json.loads(state.read_text(encoding="utf-8"))
        if url.startswith(s["base"]):
            return s["headers"]
    return {}


def detonate_in_daytona(daytona, url):
    sandbox = daytona.v0.create()
    try:
        sandbox.process.exec(f"mkdir -p {DIR}")
        sandbox.fs.upload_file((ROOT / "chamber" / "detonate.py").read_bytes(), f"{DIR}/detonate.py")
        cmd = ["python3", f"{DIR}/detonate.py", url, "--out", f"{DIR}/evidence.json"]
        for k, v in preview_headers(url).items():
            cmd += ["--header", f"{k}: {v}"]
        run = sandbox.process.exec(" ".join(shlex.quote(c) for c in cmd), timeout=90)
        try:
            return json.loads(sandbox.fs.download_file(f"{DIR}/evidence.json"))
        except Exception as exc:
            raise RuntimeError(f"detonation failed: {exc}\n{(run.result or '')[-500:]}")
    finally:
        daytona.v0.delete(sandbox)


def detonate_locally(url):
    if urlparse(url).hostname not in ("127.0.0.1", "localhost"):
        sys.exit("--local only works for localhost test pages. Real scam links must go through Daytona.")
    out = tempfile.NamedTemporaryFile(suffix=".json", delete=False).name
    subprocess.run([sys.executable, str(ROOT / "chamber" / "detonate.py"), url, "--out", out],
                   timeout=90, capture_output=True)
    return json.loads(pathlib.Path(out).read_text(encoding="utf-8"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("message", nargs="+", help="the suspicious message or link")
    ap.add_argument("--local", action="store_true", help="debug mode: run on localhost, no Daytona")
    ap.add_argument("--no-model", action="store_true", help="skip Nosana, use built-in rules only")
    args = ap.parse_args()

    message = " ".join(args.message)
    urls = list(dict.fromkeys(u.rstrip(".,;") for u in URL_RE.findall(message)))[:3]
    if not urls:
        sys.exit("No link found in that message. Include the full http(s):// link.")
    print(f"[1/4] Found {len(urls)} link(s): " + ", ".join(urls))

    print(f"[2/4] Detonating in {'a LOCAL test run' if args.local else 'throwaway Daytona sandboxes'}...")
    if args.local:
        evidence = [detonate_locally(u) for u in urls]
    else:
        from common import daytona_client
        daytona = daytona_client()
        with cf.ThreadPoolExecutor(max_workers=len(urls)) as pool:
            evidence = list(pool.map(lambda u: detonate_in_daytona(daytona, u), urls))
    for e in evidence:
        print(f"      {e['input_url']} -> hops={len(e['redirect_chain'])} "
              f"password_form={e['has_password_field']} submitted={len(e['submissions'])} error={e['error']}")

    print("[3/4] Judging the evidence...")
    rules = rules_verdict(message, evidence)
    result = rules
    if not args.no_model:
        try:
            result = model_verdict(message, evidence)
            print("      verdict by: open model on Nosana")
        except (Exception, SystemExit) as exc:
            print(f"      Nosana model unavailable ({' '.join(str(exc).split())[:120]}). Using built-in rules instead.")
    else:
        print("      verdict by: built-in rules (--no-model)")

    print("[4/4] Writing report...")
    outdir = ROOT / "reports" / time.strftime("%Y%m%d-%H%M%S")
    report = write_reports(outdir, message, evidence, result, rules)

    print("\n" + "=" * 60)
    print(f" VERDICT: {result['verdict']}   risk {result['risk_score']}/100   ({result['scam_type']})")
    print(f" {result['summary']}")
    for t in result["tactics"]:
        print(f"  - {t}")
    for e in evidence:
        for s in e["submissions"]:
            print(f" Fake credentials were sent to: {s['sent_to_host']}")
    print("=" * 60)
    print(f"Report: {report}")


if __name__ == "__main__":
    main()
