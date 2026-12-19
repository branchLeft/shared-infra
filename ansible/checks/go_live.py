"""The one switch that says whether the platform is live.

Read by release_gate.py (where each changed host goes) and release_steps.py (night delivery).
Owned by the owner alone, see CODEOWNERS.
"""

from __future__ import annotations

# False until go-live. True holds every host with changes for the owner's approval, day and night,
# and stops night delivery of automatic starts. The owner switches it on, not an agent.
GO_LIVE = False
