"""shell heredoc 正文剥离单元测试（2026-11 客户误报）。

`cat > page-map.json <<EOF` 的正文是数据：quoted 正文全剥；unquoted 正文在
无 $()/反引号时剥、含命令替换时保留；解释器 heredoc（bash <<EOF）正文是
脚本，不剥；命令行上的真实重定向目标始终保留。

双端同一用例集见 ts/src/__tests__/shell-heredoc-stripping.test.ts。
"""

from agent_moss.engine.written_content_analyzer import (
    strip_shell_docs_only,
    strip_shell_heredocs_only,
)


def test_quoted_heredoc_body_stripped():
    out = strip_shell_heredocs_only("cat > page.json <<'EOF'\n/etc/passwd rm -rf /\nEOF")
    assert "/etc/passwd" not in out
    assert "rm -rf" not in out


def test_unquoted_heredoc_body_stripped():
    out = strip_shell_heredocs_only("cat > page.json <<EOF\n/etc/passwd rm -rf /\nEOF")
    assert "/etc/passwd" not in out
    assert "rm -rf" not in out


def test_unquoted_heredoc_command_substitution_kept():
    out = strip_shell_heredocs_only("cat > x.txt <<EOF\n$(rm -rf /)\nEOF")
    assert "$(rm -rf /)" in out


def test_interpreter_heredoc_kept():
    out = strip_shell_heredocs_only("bash <<EOF\nrm -rf /\nEOF")
    assert "rm -rf /" in out


def test_redirect_target_kept():
    out = strip_shell_heredocs_only("cat > /etc/passwd <<EOF\nhello\nEOF")
    assert "/etc/passwd" in out
    assert "hello" not in out


def test_comments_only_stripped_by_docs_variant():
    assert "# note" not in strip_shell_docs_only("echo hi # note")
    assert "# note" in strip_shell_heredocs_only("echo hi # note")
