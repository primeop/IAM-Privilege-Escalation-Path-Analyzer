"""Report renderers (text, JSON, SARIF)."""

from .text import render_text
from .json_out import render_json
from .sarif import render_sarif

__all__ = ["render_text", "render_json", "render_sarif"]
