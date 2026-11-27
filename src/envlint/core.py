from __future__ import annotations

import json
import math
import re
import tomllib
from pathlib import Path
from typing import Any


MAX_FILE_BYTES = 1_048_576
MAX_NESTING_DEPTH = 100
SUPPORTED_TYPES = {"string", "integer", "number", "boolean", "object", "array", "null"}
SENSITIVE_KEY = re.compile(
    r"(?:^|[_.-])(?:password|passwd|secret|token|api[-_]?key|"
    r"private[-_]?key|access[-_]?key)(?:$|[_.-])",
    re.IGNORECASE,
)
WEAK_DEFAULTS = {
    "",
    "changeme",
    "change-me",
    "change_me",
    "default",
    "example",
    "password",
    "password123",
    "secret",
    "test",
    "your_password",
    "your_secret",
    "your_secret_here",
    "123456",
}


class InputError(Exception):
    """Raised when an input file or schema cannot be safely processed."""


def _read_text(path: Path) -> str:
    try:
        with path.open("rb") as source:
            data = source.read(MAX_FILE_BYTES + 1)
    except OSError as error:
        raise InputError("cannot read file") from error

    if len(data) > MAX_FILE_BYTES:
        raise InputError("file exceeds the 1 MiB size limit")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise InputError("file is not valid UTF-8") from error


def _json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise InputError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _parse_env(text: str) -> dict[str, Any]:
    values: dict[str, Any] = {}
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()

        match = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)", line)
        if not match:
            raise InputError(f"invalid .env syntax on line {line_number}")
        key, raw_value = match.groups()
        if key in values:
            raise InputError(f"duplicate .env key {key!r} on line {line_number}")

        raw_value = raw_value.strip()
        if raw_value.startswith('"'):
            try:
                value, end = _read_quoted(raw_value, '"')
            except ValueError as error:
                raise InputError(f"invalid quoted value on line {line_number}") from error
            trailing = raw_value[end:].strip()
            if trailing and not trailing.startswith("#"):
                raise InputError(f"unexpected text after value on line {line_number}")
        elif raw_value.startswith("'"):
            try:
                value, end = _read_quoted(raw_value, "'")
            except ValueError as error:
                raise InputError(f"invalid quoted value on line {line_number}") from error
            trailing = raw_value[end:].strip()
            if trailing and not trailing.startswith("#"):
                raise InputError(f"unexpected text after value on line {line_number}")
        else:
            value = re.split(r"\s+#", raw_value, maxsplit=1)[0].rstrip()
        values[key] = value
    return values


def _read_quoted(text: str, quote: str) -> tuple[str, int]:
    escaped = False
    for index in range(1, len(text)):
        character = text[index]
        if quote == '"' and character == "\\" and not escaped:
            escaped = True
            continue
        if character == quote and not escaped:
            raw = text[: index + 1]
            if quote == '"':
                return json.loads(raw), index + 1
            return raw[1:-1], index + 1
        escaped = False
    raise ValueError("unterminated quoted value")


def _detect_format(path: Path, override: str | None) -> str:
    if override:
        return override
    name = path.name.lower()
    if name == ".env" or name.startswith(".env."):
        return "env"
    suffix = path.suffix.lower()
    formats = {".json": "json", ".toml": "toml", ".yaml": "yaml", ".yml": "yaml"}
    if suffix in formats:
        return formats[suffix]
    raise InputError("cannot detect file format; specify --format")


def _load_yaml(text: str) -> Any:
    try:
        import yaml
        from yaml.events import AliasEvent
    except ImportError as error:
        raise InputError("YAML support requires PyYAML; install envlint with its dependencies") from error

    try:
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(event, AliasEvent) or getattr(event, "anchor", None) is not None:
                raise InputError("YAML anchors and aliases are not supported")
        return yaml.safe_load(text)
    except InputError:
        raise
    except RecursionError as error:
        raise InputError("configuration nesting exceeds the supported depth") from error
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        location = f" on line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise InputError(f"invalid YAML syntax{location}") from error


def load_config(path: Path, format_override: str | None = None) -> dict[str, Any]:
    text = _read_text(path)
    format_name = _detect_format(path, format_override)

    try:
        if format_name == "env":
            data = _parse_env(text)
        elif format_name == "json":
            data = json.loads(text, object_pairs_hook=_json_object)
        elif format_name == "toml":
            data = tomllib.loads(text)
        elif format_name == "yaml":
            data = _load_yaml(text)
        else:
            raise InputError(f"unsupported file format {format_name!r}")
    except InputError:
        raise
    except RecursionError as error:
        raise InputError("configuration nesting exceeds the supported depth") from error
    except json.JSONDecodeError as error:
        raise InputError(f"invalid JSON syntax on line {error.lineno}, column {error.colno}") from error
    except tomllib.TOMLDecodeError as error:
        line = getattr(error, "lineno", None)
        location = f" on line {line}" if line else ""
        raise InputError(f"invalid TOML syntax{location}") from error

    if not isinstance(data, dict):
        raise InputError("configuration root must be an object or mapping")
    _check_nesting(data)
    return data


def load_schema(path: Path) -> dict[str, dict[str, Any]]:
    try:
        raw_schema = json.loads(_read_text(path), object_pairs_hook=_json_object)
    except InputError:
        raise
    except json.JSONDecodeError as error:
        raise InputError(f"invalid schema JSON on line {error.lineno}, column {error.colno}") from error

    if not isinstance(raw_schema, dict) or set(raw_schema) != {"properties"}:
        raise InputError("schema must contain only a top-level 'properties' object")
    properties = raw_schema["properties"]
    if not isinstance(properties, dict):
        raise InputError("schema 'properties' must be an object")

    for key, rule in properties.items():
        if not isinstance(key, str) or not key or not isinstance(rule, dict):
            raise InputError("each schema property must have a non-empty name and an object rule")
        unknown = set(rule) - {"type", "required", "sensitive", "insecure_defaults"}
        if unknown:
            raise InputError(f"unknown rule field for {key!r}")
        if rule.get("type") not in SUPPORTED_TYPES:
            raise InputError(f"invalid or missing type for schema property {key!r}")
        for flag in ("required", "sensitive"):
            if flag in rule and not isinstance(rule[flag], bool):
                raise InputError(f"schema field {flag!r} for {key!r} must be a boolean")
        if "insecure_defaults" in rule and not isinstance(rule["insecure_defaults"], list):
            raise InputError(f"schema field 'insecure_defaults' for {key!r} must be an array")
    return properties


def _flatten(data: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    pending = [(data, "")]
    while pending:
        current, prefix = pending.pop()
        for key, child in current.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            result[path] = child
            if isinstance(child, dict):
                pending.append((child, path))
    return result


def _check_nesting(data: dict[str, Any]) -> None:
    pending: list[tuple[Any, int]] = [(data, 0)]
    while pending:
        value, depth = pending.pop()
        if not isinstance(value, (dict, list)):
            continue
        if depth > MAX_NESTING_DEPTH:
            raise InputError(f"configuration nesting exceeds the {MAX_NESTING_DEPTH}-level limit")
        children = value.values() if isinstance(value, dict) else value
        pending.extend((child, depth + 1) for child in children if isinstance(child, (dict, list)))


def _coerce_env(value: Any, expected: str) -> Any:
    if not isinstance(value, str):
        return value
    stripped = value.strip()
    try:
        if expected == "integer" and re.fullmatch(r"[+-]?(?:0|[1-9][0-9]*)", stripped):
            return int(stripped)
        if expected == "number":
            number = float(stripped)
            return number if math.isfinite(number) else value
        if expected == "boolean" and stripped.lower() in {"true", "false"}:
            return stripped.lower() == "true"
        if expected in {"array", "object", "null"}:
            return json.loads(stripped)
    except (ValueError, json.JSONDecodeError):
        return value
    return value


def _has_type(value: Any, expected: str) -> bool:
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "string":
        return isinstance(value, str)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    return value is None


def _same_value(value: Any, candidate: Any) -> bool:
    if isinstance(value, str) and isinstance(candidate, str):
        return value.strip().casefold() == candidate.strip().casefold()
    if type(value) is not type(candidate):
        return False
    return value == candidate


def validate(
    config: dict[str, Any],
    properties: dict[str, dict[str, Any]],
    is_env: bool = False,
) -> list[str]:
    values = _flatten(config)
    findings: list[str] = []
    for key, rule in properties.items():
        if key not in values:
            if rule.get("required", False):
                findings.append(f"{key}: missing required key")
            continue

        value = values[key]
        expected = rule["type"]
        checked_value = _coerce_env(value, expected) if is_env else value
        if not _has_type(checked_value, expected):
            actual = _type_name(checked_value)
            findings.append(f"{key}: expected {expected}, got {actual}")
            continue

        insecure = rule.get("insecure_defaults", [])
        if any(_same_value(checked_value, candidate) for candidate in insecure):
            findings.append(f"{key}: insecure default detected")
            continue

        if rule.get("sensitive", False) or SENSITIVE_KEY.search(key):
            if isinstance(value, str) and value.strip().casefold() in WEAK_DEFAULTS:
                findings.append(f"{key}: insecure placeholder for a sensitive value")
    return findings


def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    return "unknown"
