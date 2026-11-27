from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .core import InputError, load_config, load_schema, validate


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="envlint",
        description="Validate environment and configuration files against a schema.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--schema", required=True, type=Path, help="JSON schema file")
    parser.add_argument(
        "--format",
        choices=("env", "json", "toml", "yaml"),
        help="override format detection for every input file",
    )
    parser.add_argument("files", nargs="+", type=Path, help="files to validate")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        schema = load_schema(args.schema)
    except InputError as error:
        print(f"envlint: schema {args.schema}: {error}", file=sys.stderr)
        return 2

    has_findings = False
    has_input_errors = False
    for path in args.files:
        try:
            config = load_config(path, args.format)
            is_env = args.format == "env" or (
                args.format is None
                and (path.name.lower() == ".env" or path.name.lower().startswith(".env."))
            )
            findings = validate(config, schema, is_env=is_env)
        except InputError as error:
            print(f"{path}: error: {error}", file=sys.stderr)
            has_input_errors = True
            continue

        if findings:
            has_findings = True
            for finding in findings:
                print(f"{path}: {finding}")
        else:
            print(f"{path}: OK")

    if has_input_errors:
        return 2
    return 1 if has_findings else 0
