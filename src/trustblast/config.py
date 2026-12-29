"""
Project config file for the CLI (`trustblast.yaml`).

Lookup order for the file: `--config PATH`, then $TRUSTBLAST_CONFIG, then `trustblast.yaml` or
`.trustblast.yaml` in the current directory. Command-line flags always win over the file.

    defaults:                 # applied to every command that has the option
      profile: audit-readonly
      min_confidence: 0.3
      severity: [critical, high]
      exclude_pattern: ["cloudtrail_*"]
      fail_on: high
      output_formats: [sarif]
      output_directory: reports
      context: ["aws:MultiFactorAuthPresent=false"]
    analyze:                  # per-command overrides
      max_hops: 3

Keys are option names with `-` or `_` (`min-confidence` == `min_confidence`). Unknown keys are an
error, so a typo cannot silently disable a setting such as `fail_on`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import click
import yaml

DEFAULT_NAMES = ("trustblast.yaml", ".trustblast.yaml")


class ConfigError(click.ClickException):
    pass


def find_config(explicit: str | None, cwd: Path | None = None) -> Path | None:
    if explicit:
        path = Path(explicit)
        if not path.is_file():
            raise ConfigError(f"config file not found: {explicit}")
        return path
    base = cwd or Path.cwd()
    for name in DEFAULT_NAMES:
        if (base / name).is_file():
            return base / name
    return None


def load_config(path: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text())
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read config {path}: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be a mapping")
    return data


def _key_to_param(cmd: click.Command) -> dict[str, str]:
    """Map every spelling a user may write for an option to the click parameter name."""
    out: dict[str, str] = {}
    for p in cmd.params:
        if p.name is None or p.name == "help":
            continue
        out[p.name.replace("-", "_")] = p.name
        for opt in p.opts:
            if opt.startswith("--"):
                out[opt[2:].replace("-", "_")] = p.name
    return out


def _convert(param: click.Parameter, value: Any) -> Any:
    if getattr(param, "multiple", False) and not isinstance(value, list):
        return [value]
    return value


def build_default_map(group: click.Group, cfg: dict[str, Any], source: Path) -> dict[str, Any]:
    """Translate a loaded config into a click `default_map`, validating every key."""
    commands = group.commands
    unknown_top = set(cfg) - {"defaults", *commands}
    if unknown_top:
        raise ConfigError(
            f"{source}: unknown section(s) {sorted(unknown_top)}; "
            f"valid: defaults, {', '.join(sorted(commands))}"
        )
    defaults = cfg.get("defaults") or {}
    if not isinstance(defaults, dict):
        raise ConfigError(f"{source}: 'defaults' must be a mapping")

    result: dict[str, Any] = {}
    used_default_keys: set[str] = set()
    for name, cmd in commands.items():
        keymap = _key_to_param(cmd)
        params = {p.name: p for p in cmd.params}
        section = cfg.get(name) or {}
        if not isinstance(section, dict):
            raise ConfigError(f"{source}: '{name}' must be a mapping")
        merged: dict[str, Any] = {}
        for key, value in defaults.items():
            pname = keymap.get(str(key).replace("-", "_"))
            if pname:                       # defaults silently skip commands lacking the option
                merged[pname] = _convert(params[pname], value)
                used_default_keys.add(key)
        for key, value in section.items():
            pname = keymap.get(str(key).replace("-", "_"))
            if pname is None:
                raise ConfigError(
                    f"{source}: '{key}' is not an option of '{name}'. "
                    f"Valid: {', '.join(sorted(k for k in keymap if k != 'help'))}"
                )
            merged[pname] = _convert(params[pname], value)
        if merged:
            result[name] = merged

    stray = set(defaults) - used_default_keys
    if stray:
        raise ConfigError(f"{source}: 'defaults' key(s) {sorted(stray)} match no command option")
    return result
