"""Vajra — authorized-use, human-in-the-loop AI web-application pentest orchestrator."""

import warnings

# langchain-core emits this at import on Python 3.14; it doesn't affect us.
warnings.filterwarnings(
    "ignore",
    message="Core Pydantic V1 functionality isn't compatible",
    category=UserWarning,
)

__version__ = "0.1.0"
