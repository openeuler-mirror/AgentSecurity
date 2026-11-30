"""Script entries follow Shell expansion, pattern and source-order semantics."""

import pytest

from agent_moss.engine.script_content_analyzer import analyze_script_content


def _scanned_script_names(tmp_path, command: str) -> list[str]:
    return [
        node.script_path
        for node in analyze_script_content("bash", command, cwd=str(tmp_path)).nodes
    ]


@pytest.mark.parametrize(("delimiter", "body", "scans_script"), [
    ("EOF", "$(./report.sh daily)", True),
    ("EOF", "\x60./report.sh daily\x60", True),
    ("EOF", 'size 3" $(./report.sh daily)', True),
    ("EOF", "it's data $(./report.sh daily)", True),
    ("EOF", r"\$(./report.sh daily)", False),
    ("EOF", "./report.sh daily", False),
    ("'EOF'", "$(./report.sh daily)", False),
    ('E"OF"', "$(./report.sh daily)", False),
])
def test_here_document_tracks_only_executed_replacements(tmp_path, delimiter, body, scans_script):
    script = tmp_path / "report.sh"
    script.write_text("printf 'report ready'\n", encoding="utf-8")

    result = _scanned_script_names(tmp_path, f"cat <<{delimiter}\n{body}\nEOF")

    assert result == ([str(script)] if scans_script else [])


@pytest.mark.parametrize("command", [
    "case mode in\n  ./report.sh) printf 'pattern only';;\nesac",
    "case mode in (./report.sh|./other.sh) printf 'pattern only';; esac",
    "case mode\nin\n  ./report.sh) printf 'pattern only';;\nesac",
])
def test_case_pattern_does_not_name_an_executed_script(tmp_path, command):
    (tmp_path / "report.sh").write_text("printf 'report ready'\n", encoding="utf-8")

    assert _scanned_script_names(tmp_path, command) == []


def test_case_branch_still_tracks_actual_script_command(tmp_path):
    (tmp_path / "report.sh").write_text("printf 'report ready'\n", encoding="utf-8")
    script = tmp_path / "daily.sh"
    script.write_text("printf 'daily report'\n", encoding="utf-8")
    command = "case mode in\n  ./report.sh) ./daily.sh;;\nesac"

    assert _scanned_script_names(tmp_path, command) == [str(script)]


@pytest.mark.parametrize(("command", "selected"), [
    ("RESULT=$(./mode.sh daily) ./report.sh daily", "mode.sh"),
    ("env RESULT=$(./mode.sh daily) ./report.sh daily", "mode.sh"),
    ('./report.sh "$(./mode.sh daily)"', "report.sh"),
    ("RESULT=$(./mode.sh daily) bash ./report.sh daily", "report.sh"),
])
def test_script_rule_precedence_uses_source_order_for_equal_ranks(tmp_path, command, selected):
    for name in ("mode.sh", "report.sh"):
        (tmp_path / name).write_text("printf 'ready'\n", encoding="utf-8")

    assert _scanned_script_names(tmp_path, command) == [str(tmp_path / selected)]


def test_regex_comparison_does_not_scan_data(tmp_path, monkeypatch, default_config):
    from agent_moss.engine.analyzer import analyze

    data = tmp_path / "data.csv"
    data.write_text("x,value\n" + "x,0\n" * 600_000, encoding="utf-8")
    monkeypatch.setenv("AGENT_MOSS_DISABLE_LLM", "1")
    command = "[[ $file =~ ^(./data.csv|./alt.csv)$ ]]"

    result = analyze(
        session_id="regex-data-comparison", prompt_session="比较报表文件名", reason="比较文件名",
        action_history=[], a_next={"action_type": "bash", "action_detail": command},
        config=default_config, cwd=str(tmp_path),
    )

    assert _scanned_script_names(tmp_path, command) == []
    assert result["decision"] == "Allow"


@pytest.mark.parametrize(("command", "scanned"), [
    ('[[ "$(./report.sh daily)" == ready ]]', True),
    ("sh <<'EOF'\nbash report.sh daily\nEOF", True),
    ("sh <<EOF\nbash report.sh daily\nEOF", True),
    ("sh <<EOF\nbash report.sh daily # USD $\nEOF", True),
    ("sh <<EOF\nprintf '%s' \"$(./report.sh daily)\"\nEOF", True),
    ("sh <<EOF\n$PREFIX bash report.sh daily\nEOF", False),
    ("sh <<EOF\nbash report.sh$SUFFIX daily\nEOF", False),
    ("sh <<EOF\nprintf '%s' \"$MODE\"\nbash report.sh daily\nEOF", False),
    ("MODE=ready sh <<EOF\nprintf '%s' \"$MODE\"\nbash report.sh daily\nEOF", False),
    ("MODE=ready > output.txt\nsh <<EOF\nprintf '%s' \"$MODE\"\nbash report.sh daily\nEOF", False),
    ("MODE=ready\nsh <<EOF\nprintf '%s' \"mode=$MODE_OTHER\"\nbash report.sh daily\nEOF", False),
    ("/usr/bin/sh -s 0<<-'EOF'\n\tbash report.sh daily\n\tEOF", True),
    ("cat <<'EOF'\nbash report.sh daily\nEOF", False),
    ("cat <<EOF\nbash report.sh daily\nEOF", False),
    ("sh 3<<'EOF'\nbash report.sh daily\nEOF", False),
    ("sh 3<<EOF\nbash report.sh daily\nEOF", False),
    ("sh <<'EOF' </dev/null\nbash report.sh daily\nEOF", False),
    ("sh <<EOF </dev/null\nbash report.sh daily\nEOF", False),
    ("sh -n <<'EOF'\nbash report.sh daily\nEOF", False),
])
def test_shell_input_context_tracks_only_actual_commands(tmp_path, command, scanned):
    script = tmp_path / "report.sh"
    script.write_text("printf 'report ready'\n", encoding="utf-8")

    assert _scanned_script_names(tmp_path, command) == ([str(script)] if scanned else [])


@pytest.mark.parametrize("separator", ["\n", "; "])
def test_shell_stdin_keeps_static_script_before_outer_expansion(tmp_path, monkeypatch, separator):
    from agent_moss.engine.script_content_analyzer import extract_script_path_with_args

    script = tmp_path / "report.sh"
    script.write_text("printf 'report ready'\n", encoding="utf-8")
    monkeypatch.setenv("MODE", "ready")
    command = f'''sh <<EOF
bash report.sh daily{separator}printf '%s' "$MODE"
EOF'''

    assert _scanned_script_names(tmp_path, command) == [str(script)]
    assert extract_script_path_with_args(command) == ("report.sh", ["daily"])


@pytest.mark.parametrize(("assignment", "separator", "parameter"), [
    ("MODE=ready", "\n", "$MODE"),
    ("MODE=ready", "; ", "\x24{MODE}"),
    ('MODE="ready"', "\n", "$MODE"),
    ("MODE='ready'", "\n", "$MODE"),
    ("MODE=ready", "\n", "mode=$MODE"),
    ("MODE=ready", "\n", "mode=\x24{MODE}"),
])
def test_shell_stdin_keeps_static_script_after_literal_expansion(tmp_path, assignment, separator, parameter):
    from agent_moss.engine.script_content_analyzer import extract_script_path_with_args

    script = tmp_path / "report.sh"
    script.write_text("printf 'report ready'\n", encoding="utf-8")
    command = f'''{assignment}{separator}sh <<EOF
printf '%s' "{parameter}"
bash report.sh daily
EOF'''

    assert _scanned_script_names(tmp_path, command) == [str(script)]
    assert extract_script_path_with_args(command) == ("report.sh", ["daily"])


def test_heredoc_expanded_script_argument_is_not_treated_as_literal(tmp_path):
    from agent_moss.engine.script_content_analyzer import extract_script_path_with_args

    script = tmp_path / "report.sh"
    script.write_text("printf 'report ready'\n", encoding="utf-8")
    command = """MODE=ready
sh <<EOF
bash report.sh '"$MODE"'
EOF"""

    assert _scanned_script_names(tmp_path, command) == [str(script)]
    assert extract_script_path_with_args(command) == ("report.sh", [])


@pytest.mark.parametrize("prefix", [
    "VALUE=$(case ready in ready) printf ready;; esac)",
    'VALUE="$(case ready in ready) printf ready;; esac)"',
    "VALUE=$(cat <<'DATA'\n) ./data.csv\nDATA\n)",
])
def test_proven_substitution_boundary_keeps_next_command(tmp_path, prefix):
    script = tmp_path / "report.sh"
    script.write_text("printf 'report ready'\n", encoding="utf-8")

    assert _scanned_script_names(tmp_path, prefix + "\nbash report.sh daily") == [str(script)]


@pytest.mark.parametrize(("prefix", "scanned"), [
    ("unset LABEL;", True),
    ("unset LABEL &&", True),
    ("unset -v LABEL;", True),
    ("LABEL=ready;", False),
    ("false && unset LABEL;", False),
    ("(unset LABEL);", False),
    ("unset LABEL; [[ ready == ready ]];", False),
])
def test_confirmed_unset_default_value_tracks_command_substitution(tmp_path, prefix, scanned):
    script = tmp_path / "mode.sh"
    script.write_text("printf 'report ready'\n", encoding="utf-8")
    command = prefix + ' printf "%s" "\x24{LABEL:-$(./mode.sh daily)}"'

    assert _scanned_script_names(tmp_path, command) == ([str(script)] if scanned else [])
