"""The one place the API key lives, and the only module allowed to read it.

The operator's rule: he changes the key in one file, and nothing else reads it.
So the key arrives here and leaves only as a ready-made header or as a masked
description. `repr`, `str`, `describe()` and every error message in this module
are written so the value cannot leak into a log, a report, `config-check` or the
export.

The trap from his own design document is handled explicitly: in YAML a value
that begins with `&` is an anchor and `yaml.safe_load` turns `api_key: &abc` into
`None`, while a value beginning with `*` is an alias and makes `safe_load` raise.
Both cases fall back to a literal line read, so a key is never silently empty and
the file never has to be rewritten to work.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, PrivateAttr

ENV_KEY = "ZER0X_API_KEY"
ENV_MODEL = "ZER0X_MODEL"
ENV_SYNTHESIS_MODEL = "ZER0X_SYNTHESIS_MODEL"

DEFAULT_CONFIG_PATH = "config.yaml"

#: A key is a printable token: no spaces, no newlines, 16 to 512 characters.
_KEY_RE = re.compile(r"^[A-Za-z0-9_\-./+=~&*:@#]{16,512}$")
_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:\-]{0,119}$")
_PLACEHOLDERS = ("your", "xxx", "changeme", "placeholder", "example", "todo", "none")

_LINE_RE = r"^\s*{name}\s*:\s*(?P<value>.*)$"


class ApiKeyError(RuntimeError):
    """Configuration is unusable. The message never contains the value."""


def _strip_value(raw: str) -> str:
    value = raw.strip()
    if value.endswith(" #"):
        value = value.split(" #", 1)[0].strip()
    for quote in ('"', "'"):
        if len(value) >= 2 and value.startswith(quote) and value.endswith(quote):
            return value[1:-1]
    return value


def _literal_field(text: str, name: str) -> str | None:
    """Read one field straight off the line, ignoring YAML semantics.

    This is what recovers `api_key: &abc123...` (an anchor that safe_load turns
    into None) and `api_key: *abc123...` (an alias that makes safe_load raise).
    """
    match = re.search(_LINE_RE.format(name=re.escape(name)), text, re.MULTILINE)
    if not match:
        return None
    value = _strip_value(match.group("value"))
    return value or None


def read_yaml_config(path: str | Path) -> dict:
    """safe_load first; on a YAML error or an empty anchor, read the line literally."""
    file = Path(path)
    if not file.exists():
        raise ApiKeyError(f"api config not found: {file}")
    text = file.read_text(encoding="utf-8")
    data: dict = {}
    try:
        loaded = yaml.safe_load(text)
        if isinstance(loaded, dict):
            data = loaded
    except yaml.YAMLError:
        data = {}
    for name in ("api_key", "model", "synthesis_model", "base_url"):
        if not data.get(name):
            literal = _literal_field(text, name)
            if literal:
                data[name] = literal
    return data


def validate_key(value: str, *, origin: str) -> str:
    key = (value or "").strip()
    if not key:
        raise ApiKeyError(f"api key is empty ({origin})")
    if any(ch.isspace() for ch in key):
        raise ApiKeyError(f"api key contains whitespace ({origin}); quote it in config.yaml")
    if not _KEY_RE.match(key):
        raise ApiKeyError(
            f"api key has an unexpected format ({origin}): expected 16-512 printable "
            f"characters, got {len(key)}"
        )
    low = key.lower()
    if any(marker in low for marker in _PLACEHOLDERS):
        raise ApiKeyError(f"api key looks like a placeholder ({origin})")
    return key


def validate_model(value: str, *, origin: str) -> str:
    model = (value or "").strip()
    if not model:
        raise ApiKeyError(f"model name is empty ({origin})")
    if not _MODEL_RE.match(model):
        raise ApiKeyError(f"model name has an unexpected format ({origin}): {model[:40]!r}")
    return model


class ApiConfig(BaseModel):
    """The key and the one model it may drive. Never printed, never dumped.

    The key is a private attribute on purpose: `model_dump()` cannot leak it,
    because it is not a field.

    `model` is the classification/extraction model (default
    `ai.MODEL_CLASSIFY`, `gemini-3.5-flash-lite`). `synthesis_model` is
    optional: when set, only the final prose pass (`explain`) is routed
    to it (default `ai.MODEL_SYNTHESIS`, `gemini-3.8-flash`); when empty,
    `explain` uses `model` too. See `runner.GeminiClient.model_for`.
    """

    model_config = ConfigDict(extra="forbid")

    model: str
    synthesis_model: str = ""
    source: str = "file"          # file | env
    base_url: str = ""
    _key: str = PrivateAttr(default="")

    @classmethod
    def create(
        cls,
        *,
        api_key: str,
        model: str,
        source: str = "file",
        base_url: str = "",
        synthesis_model: str = "",
    ) -> "ApiConfig":
        config = cls(
            model=validate_model(model, origin=source),
            synthesis_model=(
                validate_model(synthesis_model, origin=source) if synthesis_model else ""
            ),
            source=source,
            base_url=base_url,
        )
        config._key = validate_key(api_key, origin=source)
        return config

    # -- safe presentation ---------------------------------------------- #

    def __repr__(self) -> str:
        return (
            f"ApiConfig(model={self.model!r}, "
            f"synthesis_model={self.synthesis_model!r}, "
            f"api_key={self.masked()}, source={self.source!r})"
        )

    __str__ = __repr__

    def masked(self) -> str:
        key = self._key
        tail = key[-4:] if len(key) >= 4 else ""
        return f"set (…{tail}, {len(key)} chars)"

    def describe(self) -> dict:
        """What config-check and the run header print."""
        out = {"model": self.model, "api_key": self.masked(), "source": self.source,
               "base_url": self.base_url}
        if self.synthesis_model:
            out["synthesis_model"] = self.synthesis_model
        return out

    def authorization_header(self) -> dict[str, str]:
        """The only way the key leaves this module."""
        if not self._key:
            raise ApiKeyError("api config has no key loaded")
        return {"Authorization": f"Bearer {self._key}"}

    def key_header(self, name: str = "x-goog-api-key") -> dict[str, str]:
        """Vendor-key header, for the API that takes the key in a header.

        Preferred over a query string: a key in a URL ends up in logs, history
        and error text, and none of those are places this key may appear.
        """
        if not self._key:
            raise ApiKeyError("api config has no key loaded")
        return {name: self._key}


def api_config_template() -> str:
    """The empty config.yaml a new setup starts from."""
    return (
        "# one key, one model. Quote the key: a value starting with & or * is YAML syntax.\n"
        "# model: the classification model (gemini-3.5-flash-lite). gemini-2.0-flash\n"
        "# was shut down by Google on 1 June 2026 — do not use it.\n"
        "# synthesis_model (optional): only the final prose pass (explain) goes\n"
        "# there (gemini-3.8-flash). Leave it empty to use `model` for everything.\n"
        'api_key: ""\n'
        'model: "gemini-3.5-flash-lite"\n'
        'synthesis_model: "gemini-3.8-flash"\n'
        "# or export ZER0X_API_KEY / ZER0X_MODEL and leave these empty\n"
    )


def load_api_config(
    path: str | Path = DEFAULT_CONFIG_PATH,
    *,
    environ: dict[str, str] | None = None,
) -> ApiConfig:
    """Environment wins over the file, so a shell export is enough to switch keys."""
    env = os.environ if environ is None else environ
    file_data: dict = {}
    file_error: ApiKeyError | None = None
    if Path(path).exists():
        file_data = read_yaml_config(path)
    else:
        file_error = ApiKeyError(f"api config not found: {path}")

    env_key = (env.get(ENV_KEY) or "").strip()
    env_model = (env.get(ENV_MODEL) or "").strip()
    env_synthesis = (env.get(ENV_SYNTHESIS_MODEL) or "").strip()
    if env_key:
        model = env_model or str(file_data.get("model") or "")
        synthesis = env_synthesis or str(file_data.get("synthesis_model") or "")
        return ApiConfig.create(
            api_key=env_key,
            model=model,
            source="env",
            base_url=str(file_data.get("base_url") or ""),
            synthesis_model=synthesis,
        )
    if file_error is not None and not file_data:
        raise file_error
    return ApiConfig.create(
        api_key=str(file_data.get("api_key") or ""),
        model=str(file_data.get("model") or ""),
        source="file",
        base_url=str(file_data.get("base_url") or ""),
        synthesis_model=str(file_data.get("synthesis_model") or ""),
    )
