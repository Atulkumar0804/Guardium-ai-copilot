"""
run.py — One-command launcher for Guardium AI Copilot.
Usage:  python run.py

Auto-detects the .venv and re-launches with the correct interpreter
if run from the system/conda Python by mistake.
"""

import subprocess, sys, os
from pathlib import Path

# Force UTF-8 on Windows console so emojis don't crash prints
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT  = Path(__file__).parent
VENV  = ROOT / ".venv"
VENV_PY = VENV / "Scripts" / "python.exe"   # Windows
if not VENV_PY.exists():
    VENV_PY = VENV / "bin" / "python"       # Linux/Mac

# ── If we're NOT running inside the venv, re-launch with venv Python ──────
def _in_venv() -> bool:
    return (
        sys.prefix != sys.base_prefix or
        str(VENV).lower() in sys.executable.lower()
    )

if not _in_venv() and VENV_PY.exists():
    print(f"Re-launching with venv Python: {VENV_PY}")
    os.execv(str(VENV_PY), [str(VENV_PY)] + sys.argv)
    sys.exit()  # unreachable, but keeps linters happy

# ── If venv doesn't exist at all, tell the user ───────────────────────────
if not _in_venv() and not VENV_PY.exists():
    print("ERROR: Virtual environment not found at .venv/")
    print("Run this first:")
    print("  python -m venv .venv")
    print("  .venv\\Scripts\\pip install -r requirements.txt")
    sys.exit(1)

# ── Normal startup ─────────────────────────────────────────────────────────
os.environ.setdefault("PYTHONPATH", str(ROOT))
sys.path.insert(0, str(ROOT))

print("=" * 60)
print("  Guardium AI Copilot")
print("=" * 60)
print()

print("Checking imports...", end=" ", flush=True)
try:
    from src.parser import parse_csv
    from src.risk_engine import score_events
    from src.llm_client import provider_label, is_llm_available
    print("OK")
except Exception as e:
    print(f"FAILED — {e}")
    print()
    print("Install dependencies:")
    print(f"  {sys.executable} -m pip install -r requirements.txt")
    sys.exit(1)

print(f"Python      : {sys.executable}")
print(f"LLM provider: {provider_label()}")
print(f"LLM ready   : {'Yes' if is_llm_available() else 'No'}")
print()
print("Starting dashboard at http://localhost:8501 ...")
print("Press Ctrl+C to stop.")
print()

subprocess.run(
    [sys.executable, "-m", "streamlit", "run",
     str(ROOT / "dashboard" / "app.py"),
     "--server.port=8501",
     "--server.address=0.0.0.0",
     "--server.headless=true",
     "--browser.gatherUsageStats=false"],
    cwd=str(ROOT),
    env={**os.environ, "PYTHONPATH": str(ROOT), "PYTHONIOENCODING": "utf-8"},
)
