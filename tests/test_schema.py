"""The release manifest v1 schema gives every case in cases.json its verdict.

A case marked "schema": "form-only" is valid as far as the schema can tell; the
Go code in internal/manifest must reject it, and its own test checks that.

Run with: uv run --with 'jsonschema[format]==4.25.1' --with pytest pytest tests
"""

import json
import pathlib

import jsonschema
import pytest

V1 = pathlib.Path(__file__).resolve().parent.parent / "contracts" / "release" / "v1"
SCHEMA = json.loads((V1 / "manifest.schema.json").read_text())
CASES = json.loads((V1 / "cases.json").read_text())["manifests"]

jsonschema.Draft202012Validator.check_schema(SCHEMA)
VALIDATOR = jsonschema.Draft202012Validator(
    SCHEMA, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER
)


@pytest.mark.parametrize("case", CASES, ids=[c["why"] for c in CASES])
def test_case(case):
    errors = list(VALIDATOR.iter_errors(case["manifest"]))
    expected = case["valid"] or case.get("schema") == "form-only"
    assert (not errors) == expected, [e.message for e in errors]


def test_every_field_is_described():
    """A frozen contract documents every field it defines."""

    conditions = {"if", "then", "else", "not", "anyOf"}  # rules, not field definitions

    def walk(node, where):
        if isinstance(node, dict):
            for name, prop in node.get("properties", {}).items():
                assert "description" in prop, f"{where}/{name}"
            for k, v in node.items():
                if k not in conditions:
                    walk(v, f"{where}/{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{where}/{i}")

    walk(SCHEMA, "")
