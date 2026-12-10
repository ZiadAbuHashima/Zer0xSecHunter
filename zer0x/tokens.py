"""How much a model call costs, counted rather than assumed.

The budget used to charge `len(str(packet))` as if it were tokens. That number
is neither bytes nor tokens: it is the character length of a Python dict repr,
which runs about four characters to one token on English prose and JSON. It was
conservative, which is why nothing broke, but a cap that says "tokens" has to
count tokens, and a report that says "tokens" has to name the counter.

Two counters, and whichever one ran is named in the report:

  * `tiktoken` with the `cl100k_base` encoding, when the package is installed.
    Gemini does not publish its tokenizer, so this is a proxy: a real tokenizer,
    close on English prose and JSON, never exact for the provider.
  * a heuristic, `ceil(chars / 4)`, when tiktoken is absent. The report says
    "heuristic" so nobody reads arithmetic as a measurement.

`ZER0X_TOKENIZER=heuristic` forces the fallback, which is how both paths are
tested on a machine where tiktoken is installed.
"""

from __future__ import annotations

import math
import os
from functools import lru_cache


class HeuristicCounter:
    """Four characters per token, rounded up. Documented as an estimate."""

    name = "heuristic:ceil(chars/4)"

    def count(self, text: str) -> int:
        if not text:
            return 0
        return max(1, math.ceil(len(text) / 4))


class TiktokenCounter:
    """A real tokenizer. `cl100k_base` is a proxy for the provider's own."""

    name = "tiktoken:cl100k_base"

    def __init__(self) -> None:
        import tiktoken  # imported here so the module works without it

        self._encode = tiktoken.get_encoding("cl100k_base")

    def count(self, text: str) -> int:
        if not text:
            return 0
        return len(self._encode.encode(text, disallowed_special=()))


@lru_cache(maxsize=1)
def get_counter():
    """The counter this process uses. Cached: loading an encoding is not free."""
    forced = (os.environ.get("ZER0X_TOKENIZER") or "").strip().lower()
    if forced in {"heuristic", "chars"}:
        return HeuristicCounter()
    try:
        return TiktokenCounter()
    except Exception:
        return HeuristicCounter()


def count(text: str) -> int:
    return get_counter().count(text)


def counter_name() -> str:
    return get_counter().name
