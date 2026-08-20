import sys
from pathlib import Path

_HUNT = Path(__file__).resolve().parent.parent.parent
if str(_HUNT) not in sys.path:
    sys.path.insert(0, str(_HUNT))