import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from envlint.cli import main
from envlint.core import InputError, load_config, load_schema, validate


class EnvLintTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)

    def write(self, name, contents):
        path = self.root / name
        path.write_text(contents, encoding="utf-8")
        return path

    def test_env_missing_types_and_sensitive_placeholder(self):
        schema = {
            "PORT": {"type": "integer", "required": True},
            "DEBUG": {"type": "boolean"},
            "SECRET_KEY": {"type": "string"},
            "DATABASE_URL": {"type": "string", "required": True},
        }
        config = load_config(self.write(".env", 'PORT="not-a-number"\nDEBUG=yes\nSECRET_KEY=changeme\n'))

        findings = validate(config, schema, is_env=True)

        self.assertEqual(
            findings,
            [
                "PORT: expected integer, got string",
                "DEBUG: expected boolean, got string",
                "SECRET_KEY: insecure placeholder for a sensitive value",
                "DATABASE_URL: missing required key",
            ],
        )

    def test_env_coerces_expected_types_without_expanding_values(self):
        config = load_config(self.write(".env", "PORT=8080\nDEBUG=true\nURL=$HOME\n"))
        schema = {
            "PORT": {"type": "integer"},
            "DEBUG": {"type": "boolean"},
            "URL": {"type": "string"},
        }
        self.assertEqual(validate(config, schema, is_env=True), [])
        self.assertEqual(config["URL"], "$HOME")

    def test_env_detects_typed_insecure_defaults(self):
        config = load_config(self.write(".env", "DEBUG=true\n"))
        schema = {"DEBUG": {"type": "boolean", "insecure_defaults": [True]}}
        self.assertEqual(validate(config, schema, is_env=True), ["DEBUG: insecure default detected"])

    def test_nested_json_schema_and_insecure_defaults(self):
        config = load_config(
            self.write("config.json", '{"database":{"password":"replace-me"},"enabled":true}')
        )
        schema = {
            "database.password": {
                "type": "string",
                "required": True,
                "sensitive": True,
                "insecure_defaults": ["replace-me"],
            },
            "enabled": {"type": "integer"},
        }
        self.assertEqual(
            validate(config, schema),
            [
                "database.password: insecure default detected",
                "enabled: expected integer, got boolean",
            ],
        )

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaisesRegex(InputError, "duplicate JSON key"):
            load_config(self.write("config.json", '{"key":"one","key":"two"}'))

    def test_excessively_nested_json_is_rejected_without_traceback(self):
        text = '{"value":' + "[" * 1500 + "0" + "]" * 1500 + "}"
        with self.assertRaisesRegex(InputError, "nesting exceeds"):
            load_config(self.write("config.json", text))

    def test_schema_rejects_unknown_rule_fields(self):
        path = self.write(
            "schema.json",
            json.dumps({"properties": {"KEY": {"type": "string", "fallback": "unsafe"}}}),
        )
        with self.assertRaisesRegex(InputError, "unknown rule field"):
            load_schema(path)

    def test_cli_reports_findings_without_printing_values(self):
        schema_path = self.write(
            "schema.json",
            json.dumps({"properties": {"API_TOKEN": {"type": "string"}}}),
        )
        env_path = self.write(".env", "API_TOKEN=super-secret-value\n")
        output = io.StringIO()

        with redirect_stdout(output):
            exit_code = main(["--schema", str(schema_path), str(env_path)])

        self.assertEqual(exit_code, 0)
        self.assertEqual(output.getvalue(), f"{env_path}: OK\n")

        env_path.write_text("API_TOKEN=changeme\n", encoding="utf-8")
        output = io.StringIO()
        with redirect_stdout(output):
            exit_code = main(["--schema", str(schema_path), str(env_path)])
        self.assertEqual(exit_code, 1)
        self.assertIn("insecure placeholder", output.getvalue())
        self.assertNotIn("changeme", output.getvalue())

    def test_yaml_rejects_anchors_and_unsafe_tags(self):
        try:
            import yaml  # noqa: F401
        except ImportError:
            self.skipTest("PyYAML is not installed")
        with self.assertRaisesRegex(InputError, "anchors and aliases"):
            load_config(self.write("config.yaml", "shared: &value secret\ncopy: *value\n"))
        with self.assertRaisesRegex(InputError, "invalid YAML syntax"):
            load_config(self.write("config.yaml", "key: !!python/object/apply:os.system ['echo unsafe']\n"))


if __name__ == "__main__":
    unittest.main()
