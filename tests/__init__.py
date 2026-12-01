"""Test package for YAHP.

Adds the repository root to ``sys.path`` so the tests can be run either with
``python -m unittest discover -s tests`` or with ``pytest`` from any cwd.
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
