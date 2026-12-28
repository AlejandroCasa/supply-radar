"""``promptfoo`` Python provider shim for the offline MCP red-team suite.

``redteam/promptfooconfig.yaml`` loads this file by path under the project
interpreter (``PROMPTFOO_PYTHON``). All probe/grade logic lives in the typed,
unit-tested :mod:`scripts.redteam_probes`; this shim only makes the repository
root importable and re-exports its ``call_api`` entrypoint. No LLM is called.
"""

import sys
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.redteam_probes import call_api  # noqa: E402

__all__ = ["call_api"]
