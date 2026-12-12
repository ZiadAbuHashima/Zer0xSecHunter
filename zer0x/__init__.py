"""Zer0xSecHunter — staged, human-gated recon pipeline.

Layout:
    state.py       run-state schema, asset state machine, SQLite store
    interfaces.py  stage contract, tool runner, scope gate, rate limiter, budget, checkpoints
    normalize.py   endpoint normalisation before comparison or scoring
"""

__version__ = "1.12.0"
SCHEMA_VERSION = 1
