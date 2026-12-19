# Scam Detonation Chamber: how to run it

Forward a suspicious message. Every link is opened in a **throwaway Daytona sandbox**, tested with
**fake credentials**, and judged by an **open model on Nosana**. Your laptop never touches the link.
Alook agents can run it as a tool and share the report.

## What each file does

| File | Job |
|---|---|
| `06_fake_phish_site.py` | Hosts a FAKE bank scam site in a Daytona sandbox (your safe demo target) and shows "stolen" details live |
| `07_scam_chamber.py` | The app: find links -> detonate in sandbox -> judge -> write report |
| `chamber/detonate.py` | Runs inside the sandbox. Follows redirects, fills forms with honeytokens, records where data goes |
| `chamber/fake_site.py` | The fake scam site itself |
| `chamber/analyze.py` | Rules + Nosana model verdict, and the HTML/Markdown report |

## Setup (once)

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                   # Windows: copy .env.example .env
```
Fill in `.env`: `DAYTONA_API_KEY`, `NOSANA_API_KEY`, `NOSANA_MODEL` (and `NOSANA_BASE_URL` if you use
your own deployment's endpoint, ending in `/v1`). Qwen is optional.

## Run order

1. `python 00_check_setup.py` then `python 02_daytona_run_code.py` (Daytona works?) and `python 03_nosana_chat.py` (Nosana works?)
2. Terminal A: `python 06_fake_phish_site.py` (prints the fake scam link; leave it running)
3. Terminal B: `python 07_scam_chamber.py "Merlion Bank: account locked, verify now <link from step 2>"`
4. Open the printed `reports/.../report.html`. Terminal A shows the fake credentials arriving.
5. Ctrl+C in Terminal A when done (deletes the sandbox).

## No credits yet? Test on your laptop

```bash
python chamber/fake_site.py 3000 stolen.log &          # Windows: run it in a second terminal
python 07_scam_chamber.py "http://127.0.0.1:3000/go" --local --no-model
```
`--local` only accepts localhost links, on purpose. Real links always go through Daytona.

## If something breaks

- **`'Daytona' object has no attribute 'v0'`**: you have the wrong SDK. Run `pip install -r requirements.txt` again.
- **Detonation says 401/403 or shows a warning page**: the fake site's preview link needs its token. Keep `06` running (it saves the token to `.chamber_state.json`) and use the exact link it printed.
- **Nosana unavailable**: the app falls back to built-in rules and says so. Check `NOSANA_BASE_URL`/`NOSANA_MODEL`, and that your deployment finished loading.
- **Link could not be opened**: reported as SUSPICIOUS, never "safe".

## Safety rules

Only fake credentials are ever typed. Never put real details into the chamber. The fake site uses a
made-up bank name; do not send its link to real people.
