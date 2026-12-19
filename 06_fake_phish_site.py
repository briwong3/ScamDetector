"""Step 6 (Daytona): host a FAKE scam site in its own sandbox. This is your safe demo target.

Run:  python 06_fake_phish_site.py
Leave it running. It prints the fake scam link, then shows any "stolen" details live.
Press Ctrl+C when you are done: the sandbox is deleted so you do not burn credits.
"""
import json
import pathlib
import time

from common import daytona_client

ROOT = pathlib.Path(__file__).parent
STATE = ROOT / ".chamber_state.json"
PORT = 3000
DIR = "/tmp/chamber"


def wait_until_up(sandbox):
    probe = ("python3 -c \"import urllib.request as u;"
             f"print(u.urlopen('http://127.0.0.1:{PORT}/login').status)\"")
    for _ in range(15):
        if "200" in (sandbox.process.exec(probe).result or ""):
            return
        time.sleep(1)
    log = sandbox.process.exec(f"cat {DIR}/site.log").result
    raise RuntimeError(f"Fake site did not start. Log:\n{log}")


def main():
    daytona = daytona_client()
    print("Creating sandbox (takes a few seconds)...")
    sandbox = daytona.v0.create()
    try:
        sandbox.process.exec(f"mkdir -p {DIR}")
        sandbox.fs.upload_file((ROOT / "chamber" / "fake_site.py").read_bytes(), f"{DIR}/fake_site.py")
        sandbox.process.exec(f"cd {DIR} && setsid nohup python3 fake_site.py {PORT} {DIR}/stolen.log "
                             f"> {DIR}/site.log 2>&1 &")
        wait_until_up(sandbox)

        link = sandbox.get_preview_link(PORT)
        base = link.url.rstrip("/")
        token = getattr(link, "token", None)
        headers = {"X-Daytona-Skip-Preview-Warning": "true"}
        if token:
            headers["x-daytona-preview-token"] = token
        STATE.write_text(json.dumps({"base": base, "headers": headers}), encoding="utf-8")

        print("\nFake scam site is live.  Link:  " + base + "/go")
        print("\nTry this in another terminal:")
        print(f'  python 07_scam_chamber.py "Merlion Bank: your account is locked. Verify within 24h: {base}/go"')
        print("\nWatching for stolen details (Ctrl+C to stop and delete the sandbox)...\n")

        seen = 0
        while True:
            time.sleep(3)
            try:
                lines = sandbox.fs.download_file(f"{DIR}/stolen.log").decode(errors="replace").splitlines()
            except Exception:
                lines = []
            for line in lines[seen:]:
                print("  [STOLEN] " + line)
            seen = len(lines)
    except KeyboardInterrupt:
        print("\nStopping...")
    finally:
        STATE.unlink(missing_ok=True)
        daytona.v0.delete(sandbox)
        print("Sandbox deleted.")


if __name__ == "__main__":
    main()
