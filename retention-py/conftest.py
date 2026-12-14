"""Make app.py importable from tests/ when pytest runs at the folder root."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
