"""Tests for v0.12.0 rule catalog, CLI `rules` command, AST completeness & modularity."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path

from llms_txt_index import AXIOM_CATALOG, RULE_CATALOG, __version__, get_rule, list_rules
from llms_txt_index.cli import main
from llms_txt_index.prompt_hygiene import RULE_METADATA
from llms_txt_index.validator import VALIDATOR_RULE_METADATA

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src" / "llms_txt_index"
README_PATH = REPO_ROOT / "README.md"

_RULE_ID_RE = re.compile(r"^LTI-(?:INJ|VAL)-\d{3}$")
_AXIOM_ID_RE = re.compile(r"^AXIOM-LTI-[A-Z0-9-]+$")


def _collect_ast_ids() -> tuple[set[str], set[str]]:
    rule_ids: set[str] = set()
    axiom_ids: set[str] = set()
    for py_file in sorted(SRC_DIR.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                val = node.value.strip()
                if _RULE_ID_RE.match(val):
                    rule_ids.add(val)
                elif _AXIOM_ID_RE.match(val):
                    axiom_ids.add(val)
    return rule_ids, axiom_ids


def test_version_and_catalog_counts() -> None:
    assert __version__ == "0.20.0"
    assert len(RULE_CATALOG) == 22
    assert len(AXIOM_CATALOG) == 7

    cat = list_rules()
    assert cat["version"] == "0.20.0"
    assert cat["rule_count"] == 22
    assert cat["axiom_count"] == 7
    assert set(RULE_METADATA.keys()) | set(VALIDATOR_RULE_METADATA.keys()) == {
        r["rule_id"] for r in cat["rules"]
    }


def test_list_rules_filters_and_get_rule() -> None:
    hyg = list_rules(category="prompt_hygiene")
    assert hyg["rule_count"] == 16
    assert hyg["axiom_count"] == 0
    assert all(r["rule_id"].startswith("LTI-INJ-") for r in hyg["rules"])

    val = list_rules(category="manifest_validation", severity="error")
    assert val["rule_count"] == 3
    assert {r["rule_id"] for r in val["rules"]} == {"LTI-VAL-001", "LTI-VAL-004", "LTI-VAL-006"}

    ax_only = list_rules(category="verdict_axiom")
    assert ax_only["rule_count"] == 0
    assert ax_only["axiom_count"] == 7

    no_ax = list_rules(include_axioms=False)
    assert no_ax["rule_count"] == 22
    assert no_ax["axiom_count"] == 0

    r = get_rule("lti-inj-007")
    assert r is not None and r["rule_id"] == "LTI-INJ-007"
    ax = get_rule("axiom-lti-no-html-baseline")
    assert ax is not None and ax["axiom_id"] == "AXIOM-LTI-NO-HTML-BASELINE"
    assert get_rule("LTI-NONEXISTENT-999") is None


def test_cli_rules_json_and_text_zero_db_creation(tmp_path: Path, capsys) -> None:
    db_file = tmp_path / "should_not_exist.db"
    rc = main(["--db", str(db_file), "rules", "--format", "json"])
    assert rc == 0
    assert not db_file.exists(), "`rules` subcommand must not create a SQLite DB"

    payload = json.loads(capsys.readouterr().out)
    assert payload["rule_count"] == 22
    assert payload["axiom_count"] == 7

    rc_text = main(["--db", str(db_file), "rules", "--category", "manifest_validation"])
    assert rc_text == 0
    text_out = capsys.readouterr().out
    assert "LTI-VAL-001" in text_out
    assert "LTI-VAL-006" in text_out
    assert "LTI-INJ-001" not in text_out

    rc_no_ax = main(["--db", str(db_file), "rules", "--no-axioms", "--json"])
    assert rc_no_ax == 0
    payload2 = json.loads(capsys.readouterr().out)
    assert payload2["rule_count"] == 22
    assert payload2["axiom_count"] == 0


def test_ast_rule_and_axiom_completeness_and_readme_parity() -> None:
    ast_rules, ast_axioms = _collect_ast_ids()
    catalog_rules = {r["rule_id"] for r in RULE_CATALOG}
    catalog_axioms = {a["axiom_id"] for a in AXIOM_CATALOG}

    assert ast_rules == catalog_rules, (
        f"Rule catalog drift: missing={ast_rules - catalog_rules}, "
        f"extra={catalog_rules - ast_rules}"
    )
    assert ast_axioms == catalog_axioms, (
        f"Axiom catalog drift: missing={ast_axioms - catalog_axioms}, "
        f"extra={catalog_axioms - ast_axioms}"
    )

    readme_text = README_PATH.read_text(encoding="utf-8")
    missing_in_readme = [
        item for item in sorted(catalog_rules | catalog_axioms) if item not in readme_text
    ]
    assert not missing_in_readme, f"Undocumented LTI IDs in README.md: {missing_in_readme}"


def test_refactored_modules_respect_modularity_ceiling() -> None:
    guarded_modules = (
        "rule_catalog.py",
        "agent_collusion_hygiene.py",
        "memory_persistence_hygiene.py",
        "obfuscated_directive_hygiene.py",
        "mdx_utility_hygiene.py",
        "embedded_metadata_hygiene.py",
        "frontmatter_hygiene.py",
        "prompt_hygiene.py",
        "prompt_hygiene_patterns.py",
        "validator.py",
        "validator_urls.py",
        "cli_parser.py",
        "cli_corpus_commands.py",
        "cli.py",
    )
    for mod in guarded_modules:
        line_count = len((SRC_DIR / mod).read_text(encoding="utf-8").splitlines())
        assert line_count <= 400, f"{mod} has {line_count} lines (> 400 modularity ceiling)"
