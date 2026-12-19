"""Step 5 (combo): Qwen writes code -> Daytona runs it -> Nosana explains the result.

This is a tiny "AI that can actually compute" app using three sponsors.
Make your Alook agents call it, and you are using all four.

Run: python 05_combo_code_runner.py "What is the 30th Fibonacci number?"
"""
import os
import re
import sys

from common import NOSANA_MODEL, QWEN_MODEL, ask, daytona_client, nosana_client, qwen_client

question = " ".join(sys.argv[1:]) or "How many prime numbers are there below 10,000?"

# 1. Qwen writes the code
print(f"[Qwen] writing code for: {question}")
code = ask(
    qwen_client(),
    QWEN_MODEL,
    question,
    system="Write ONE short Python 3 script that prints the answer. "
    "Standard library only. Reply with only the code in a ```python block.",
)
match = re.search(r"```(?:python)?\s*(.*?)```", code, re.S)
code = match.group(1) if match else code
print("\n" + code.strip() + "\n")

# 2. Daytona runs it safely
daytona = daytona_client()
print("[Daytona] running it in a sandbox...")
sandbox = daytona.v0.create()
try:
    output = sandbox.process.code_run(code).result.strip()
finally:
    daytona.v0.delete(sandbox)
print(f"[Daytona] output: {output}\n")

# 3. Nosana explains (optional: skipped if you have not set it up yet)
if os.getenv("NOSANA_API_KEY") and NOSANA_MODEL:
    explanation = ask(
        nosana_client(),
        NOSANA_MODEL,
        f"Question: {question}\nProgram output: {output}\nExplain the answer in two friendly sentences.",
    )
    print(f"[Nosana] {explanation}")
else:
    print("[Nosana] skipped: set NOSANA_API_KEY and NOSANA_MODEL in .env to add this step.")
