# envlint

`envlint` is a small command-line validator for `.env`, JSON, TOML, and YAML
configuration and manifest files. It reports missing required keys, type
mismatches, and insecure defaults without printing configured values.

## Install

Requires Python 3.11 or newer.

```sh
python -m pip install .
```

This installs the `envlint` command. YAML support uses PyYAML's safe loader.

## Define a schema

Create a JSON schema file such as `envlint.schema.json`:

```json
{
  "properties": {
    "APP_ENV": {
      "type": "string",
      "required": true
    },
    "PORT": {
      "type": "integer",
      "required": true
    },
    "DEBUG": {
      "type": "boolean",
      "insecure_defaults": [true]
    },
    "DATABASE.PASSWORD": {
      "type": "string",
      "sensitive": true,
      "insecure_defaults": ["replace-me"]
    }
  }
}
```

Supported types are `string`, `integer`, `number`, `boolean`, `object`,
`array`, and `null`. Nested object keys use dot notation. `.env` values are
strings; when a schema expects a non-string type, envlint checks whether the
value can be parsed as that type. Boolean values must be `true` or `false`.

Mark credentials with `sensitive: true` or use a key name containing a
segment such as `password`, `secret`, `token`, or `api_key`. Sensitive values
that are empty or common placeholders (`changeme`, `password`, `secret`,
`default`, `test`, and similar values) are flagged. Add `insecure_defaults`
for other values your project considers unsafe. Values are compared without
case sensitivity or surrounding whitespace.

## Run

```sh
envlint --schema envlint.schema.json .env config.toml manifest.yaml
```

Format is detected by file extension (`.env` and `.env.*` are env files).
Use `--format` to override detection for files without a recognized extension:

```sh
envlint --schema envlint.schema.json --format json deployment
```

Exit codes: `0` means all files passed, `1` means validation findings, and
`2` means invalid input, schema, or command-line usage. Parse errors and
findings do not include configuration values. Env files are parsed literally:
variable expansion and command substitution are never performed.

The CLI limits each input file to 1 MiB. YAML aliases and anchors are rejected
to avoid resource-amplification surprises, and YAML is loaded with
`safe_load` (custom Python object tags are not supported).

### u know i hate .md's