# conftest.py — make bin/ importable for every test, no PYTHONPATH needed.
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "bin"))
