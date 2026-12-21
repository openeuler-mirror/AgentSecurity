"""存储治理（2026-10）：单条截断 / 磁盘降级 / 归档。"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError
from contextlib import closing
from datetime import datetime, timezone
import gzip
import json
import multiprocessing
import os
from pathlib import Path
import signal
import sqlite3
import stat
from threading import Event
from types import SimpleNamespace

import pytest

from agent_gate.shared.storage import repository as repository_module
from agent_gate.shared.storage.db import Database
from agent_gate.shared.storage.maintenance import run_storage_maintenance
from agent_gate.shared.storage.record_guard import (
    clip_text,
    degrade_record,
    disk_free_percent,
    prepare_record_for_storage,
)
from agent_gate.shared.storage.repository import Repository


requires_directory_fsync = pytest.mark.skipif(os.name != "posix", reason="requires POSIX directory fsync")


def _record(**overrides):
    rec = {
        "tool_name": "bash",
        "command": "ls -la",
        "description": "",
        "cwd": "/tmp",
        "action_type": "bash",
        "action_detail": "ls -la",
    }
    rec.update(overrides)
    return rec


def _moss(decision="Allow"):
    return {
        "decision": decision,
        "risk_level": "low",
        "risk_type": "",
        "violated_layers": [],
        "reason": "",
        "confidence": 0,
        "analysis_duration_ms": 0,
    }


@pytest.fixture
def archive_batch(tmp_path):
    db = Database(str(tmp_path / "agent_gate.db"))
    db.init_schema()
    repo = Repository(db)
    agent_id = repo.get_or_create_agent("opendesk", "host")
    repo.get_or_create_session("s1", agent_id)
    call_ids = [repo.insert_tool_call("s1", _record(), _moss()) for _ in range(3)]
    for call_id in call_ids:
        repo.insert_system_snapshot("s1", call_id, {})
    yield db, repo, call_ids
    db.close()


def test_clip_text_short_untouched():
    assert clip_text("ls -la", 1024) == "ls -la"


def test_clip_text_truncates_with_digest():
    long = "a" * 2000
    out = clip_text(long, 100)
    assert out.startswith("a" * 100)
    assert "[truncated 1900B sha256:" in out
    # 校验值稳定
    assert clip_text(long, 100) == out


def test_clip_text_zero_limit_no_truncation():
    long = "x" * 500
    assert clip_text(long, 0) == long


def test_disk_free_percent_bounds(tmp_path):
    pct = disk_free_percent(tmp_path / "x.db")
    assert 0 <= pct <= 100


def test_disk_free_percent_fallback():
    assert disk_free_percent("/nonexistent/path/xyz") == 100.0


def test_degrade_record_keeps_decision():
    out = degrade_record(_record(command="x" * 2000, description="d" * 100, reason="r" * 2000))
    assert "[degraded]" in out["command"]
    assert len(out["command"]) < 600
    assert out["description"] == ""
    assert len(out["reason"]) == 256


def test_prepare_record_truncates_oversize(tmp_path):
    rec, degraded = prepare_record_for_storage(_record(command="a" * (2 * 1024 * 1024)), tmp_path / "x.db")
    assert degraded is False
    assert "[truncated" in rec["command"]
    assert len(rec["command"]) < 1024 * 1024 + 100


def test_archive_old_records(tmp_path, monkeypatch):
    monkeypatch.setattr(repository_module, "_ARCHIVE_READ_BATCH_SIZE", 3)
    db = Database(str(tmp_path / "agent_gate.db"))
    db.init_schema()
    repo = Repository(db)
    agent_id = repo.get_or_create_agent("opendesk", "host", "0.1.0")
    repo.get_or_create_session("s1", agent_id)
    call_ids = [repo.insert_tool_call("s1", _record(command=f"cmd-{i}"), _moss()) for i in range(21)]
    assert repo.delete_tool_calls([call_ids.pop(1)]) == 1  # 保留 ID 间隔
    db.execute_write("UPDATE tool_calls SET id = -2 WHERE id = ?", (call_ids[0],))
    call_ids[0] = -2
    repo.insert_system_snapshot("s1", call_ids[0], {"os": {"hostname": "一"}})
    repo.insert_system_snapshot("s1", call_ids[0], {"os": {"hostname": "二"}})
    repo.insert_system_snapshot("s1", call_ids[-1], {"os": {"hostname": "热数据"}})
    db.execute_write("INSERT INTO system_snapshots (session_id) VALUES ('s1')")
    before = [dict(row) for row in db.execute("SELECT * FROM tool_calls ORDER BY id")]
    snapshots = [dict(row) for row in db.execute("SELECT * FROM system_snapshots ORDER BY id")]

    archived, file_path = repo.archive_old_records(keep=5)
    assert archived == 15
    assert os.path.exists(file_path)
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(file_path).st_mode) == 0o600

    assert [dict(row) for row in db.execute("SELECT * FROM tool_calls ORDER BY id")] == before[-5:]
    assert [dict(row) for row in db.execute("SELECT * FROM system_snapshots ORDER BY id")] == snapshots[2:]
    assert repo.get_session("s1")["tool_call_count"] == 5
    assert db.execute("PRAGMA foreign_key_check").fetchall() == []

    with gzip.open(file_path, "rt", encoding="utf-8") as archive:
        assert [json.loads(line) for line in archive] == [
            {
                **record,
                "system_snapshots": [snapshot for snapshot in snapshots if snapshot["tool_call_id"] == record["id"]],
            }
            for record in before[:15]
        ]
    db.close()


@requires_directory_fsync
def test_archive_syncs_file_and_directories_before_commit(tmp_path, monkeypatch):
    db = Database(str(tmp_path / "agent_gate.db"))
    db.init_schema()
    repo = Repository(db)
    agent_id = repo.get_or_create_agent("opendesk", "host")
    repo.get_or_create_session("s1", agent_id)
    for _ in range(2):
        repo.insert_tool_call("s1", _record(), _moss())

    archive_dir = repo.archive_dir()
    assert not archive_dir.exists()
    events = []
    real_fsync, real_link = os.fsync, os.link

    def log_fsync(fd):
        fd_stat = os.fstat(fd)
        if stat.S_ISDIR(fd_stat.st_mode):
            assert len(list(archive_dir.glob("tool_calls-*.jsonl.gz"))) == 1
            if os.path.samestat(fd_stat, archive_dir.stat()):
                events.append("archive directory")
            else:
                assert os.path.samestat(fd_stat, archive_dir.parent.stat())
                events.append("parent directory")
        else:
            assert stat.S_ISREG(fd_stat.st_mode)
            events.append("file")
        real_fsync(fd)

    def log_link(source, target):
        real_link(source, target)
        events.append("publish")

    def log_transaction(statement):
        if statement == "BEGIN IMMEDIATE":
            events.append("write begin")
        elif statement == "COMMIT":
            events.append("write commit" if "write begin" in events else "read commit")

    monkeypatch.setattr(os, "fsync", log_fsync)
    monkeypatch.setattr(os, "link", log_link)
    db._get_connection().set_trace_callback(log_transaction)
    assert repo.archive_old_records(keep=1)[0] == 1
    assert events == [
        "read commit", "read commit", "file", "write begin", "publish",
        "archive directory", "parent directory", "write commit",
    ]
    db.close()


def test_archive_compression_allows_writes_from_other_connections(archive_batch, monkeypatch):
    db, repo, call_ids = archive_batch
    assert tuple(db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()) == (0, 0, 0)
    wal = Path(f"{db.db_path}-wal")
    compressing, resume = Event(), Event()
    real_write = gzip.GzipFile.write

    def pause_compression(stream, data):
        if not compressing.is_set():
            compressing.set()
            assert resume.wait(10)
        return real_write(stream, data)

    def register_and_record(writer, hostname):
        try:
            writing_repo = Repository(writer)
            agent_id = writing_repo.get_or_create_agent("opendesk", hostname)
            writing_repo.get_or_create_session(hostname, agent_id)
            call_id = writing_repo.insert_tool_call(hostname, _record(), _moss())
            writing_repo.insert_system_snapshot(hostname, call_id, {"os": {"hostname": hostname}})
            return call_id
        finally:
            writer.close()

    def archive_oldest_calls():
        try:
            return repo.archive_old_records(keep=1)
        finally:
            db.close()

    monkeypatch.setattr(gzip.GzipFile, "write", pause_compression)
    with ThreadPoolExecutor(max_workers=3) as pool:
        archive = pool.submit(archive_oldest_calls)
        try:
            assert compressing.wait(5)
            same_db = pool.submit(register_and_record, db, "same-database")
            separate_db = pool.submit(register_and_record, Database(db.db_path), "separate-database")
            retained = sorted([call_ids[-1], same_db.result(timeout=3), separate_db.result(timeout=3)])
            assert wal.stat().st_size > 0
            with closing(sqlite3.connect(db.db_path, timeout=0.2)) as checkpointer:
                assert checkpointer.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone() == (0, 0, 0)
            assert wal.stat().st_size == 0
            assert not archive.done()
        finally:
            resume.set()
        archived, file_path = archive.result(timeout=5)

    assert archived == 2
    with gzip.open(file_path, "rt", encoding="utf-8") as archived_file:
        records = [json.loads(line) for line in archived_file]
    assert [row["id"] for row in records] == call_ids[:2]
    assert [row["system_snapshots"][0]["tool_call_id"] for row in records] == call_ids[:2]
    assert [row[0] for row in db.execute("SELECT id FROM tool_calls ORDER BY id")] == retained
    assert [row[0] for row in db.execute("SELECT tool_call_id FROM system_snapshots ORDER BY tool_call_id")] == retained
    assert not db.execute("PRAGMA foreign_key_check").fetchall()


@pytest.mark.parametrize(("statements", "target", "error"), [
    pytest.param(
        ("UPDATE tool_calls SET command = 'updated' WHERE id = ?",),
        0, "archive batch changed during staging", id="changed-call",
    ),
    pytest.param(
        ("DELETE FROM system_snapshots WHERE tool_call_id = ?", "DELETE FROM tool_calls WHERE id = ?"),
        0, "archive batch changed during staging", id="deleted-call",
    ),
    pytest.param(
        ("INSERT INTO system_snapshots (session_id, tool_call_id) VALUES ('s1', ?)",),
        0, "archive batch changed during staging", id="added-snapshot",
    ),
    pytest.param(
        ("UPDATE system_snapshots SET os_info = '{\"hostname\": \"updated\"}' WHERE tool_call_id = ?",),
        0, "archive batch changed during staging", id="changed-snapshot",
    ),
    pytest.param(
        ("DELETE FROM system_snapshots WHERE tool_call_id = ?", "DELETE FROM tool_calls WHERE id = ?"),
        -1, "archive keep window changed during staging", id="keep-window-shrunk",
    ),
])
def test_archive_rejects_batch_changes_after_staging(archive_batch, monkeypatch, statements, target, error):
    db, repo, call_ids = archive_batch
    real_fsync = os.fsync
    state_after_edit = None

    def table_rows(conn):
        return [
            conn.execute("SELECT * FROM tool_calls ORDER BY id").fetchall(),
            conn.execute("SELECT * FROM system_snapshots ORDER BY id").fetchall(),
            conn.execute("SELECT tool_call_count FROM sessions WHERE id = 's1'").fetchall(),
        ]

    def edit_after_staging(fd):
        nonlocal state_after_edit
        real_fsync(fd)
        if not stat.S_ISREG(os.fstat(fd).st_mode) or state_after_edit is not None:
            return
        with closing(sqlite3.connect(db.db_path, timeout=0.1)) as editor:
            editor.row_factory = sqlite3.Row
            editor.execute("PRAGMA foreign_keys = ON")
            with editor:
                for statement in statements:
                    editor.execute(statement, (call_ids[target],))
                editor.execute("UPDATE sessions SET tool_call_count = (SELECT COUNT(*) FROM tool_calls)")
            state_after_edit = table_rows(editor)

    monkeypatch.setattr(os, "fsync", edit_after_staging)
    with pytest.raises(RuntimeError, match=error):
        repo.archive_old_records(keep=1)

    conn = db._get_connection()
    assert not conn.in_transaction
    assert table_rows(conn) == state_after_edit
    assert not list(repo.archive_dir().glob("*.jsonl.gz"))
    assert not list(repo.archive_dir().glob("*.tmp"))
    with closing(sqlite3.connect(db.db_path, timeout=0.1)) as other, other:
        other.execute("UPDATE agents SET agent_version = 'still-writable'")


def test_maintenance_cleans_old_archives_after_keep_window_shrinks(archive_batch, monkeypatch):
    from agent_gate.shared.storage import db as db_module
    from agent_gate.shared.storage import maintenance

    db, repo, call_ids = archive_batch
    monkeypatch.setattr(db_module, "_db", db)
    for setting, value in {
        "ARCHIVE_THRESHOLD": "3",
        "ARCHIVE_THRESHOLD_MB": "0",
        "ARCHIVE_KEEP": "1",
        "ARCHIVE_KEEP_MB": "0",
        "ARCHIVE_MAX_MB": "1",
        "ARCHIVE_MAX_AGE_DAYS": "0",
        "PROXY_ARCHIVE_THRESHOLD": "0",
    }.items():
        monkeypatch.setenv(f"AGENT_GATE_{setting}", value)
    monkeypatch.setattr(Repository, "vacuum", lambda self: pytest.fail("unexpected VACUUM"))
    monkeypatch.setattr(maintenance, "_review_after_archive", lambda *_: pytest.fail("unexpected review"))

    archive_dir = repo.archive_dir()
    archive_dir.mkdir()
    oldest = archive_dir / "tool_calls-2000-01-01.jsonl.gz"
    newest = archive_dir / "tool_calls-2000-01-02.jsonl.gz"
    for timestamp, path in enumerate((oldest, newest), start=1_700_000_000):
        path.write_bytes(b"x" * 750_000)
        os.utime(path, (timestamp, timestamp))

    def shrink_keep_window(fd):
        real_fsync(fd)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return
        with closing(sqlite3.connect(db.db_path, timeout=0.2)) as writer, writer:
            writer.execute("PRAGMA foreign_keys = ON")
            writer.execute("DELETE FROM system_snapshots WHERE tool_call_id = ?", (call_ids[-1],))
            writer.execute("DELETE FROM tool_calls WHERE id = ?", (call_ids[-1],))
            writer.execute("UPDATE sessions SET tool_call_count = 2 WHERE id = 's1'")

    real_fsync = os.fsync
    monkeypatch.setattr(os, "fsync", shrink_keep_window)
    result = run_storage_maintenance()

    assert result["skipped"] == "batch-changed"
    assert (result["archived"], result["file"]) == (0, "")
    assert result["archive_cleanup"] == {"deleted": 1, "files": 1, "bytes": 750_000}
    assert set(archive_dir.glob("*.jsonl.gz")) == {newest}
    assert not list(archive_dir.glob("*.tmp"))
    assert not db._get_connection().in_transaction
    assert [row[0] for row in db.execute("SELECT id FROM tool_calls ORDER BY id")] == call_ids[:-1]
    assert [row[0] for row in db.execute("SELECT tool_call_id FROM system_snapshots ORDER BY id")] == call_ids[:-1]
    assert repo.get_session("s1")["tool_call_count"] == 2


@pytest.mark.parametrize(("failure_stage", "error_type", "message"), [
    ("update", sqlite3.IntegrityError, "archive count update failure"),
    ("commit", sqlite3.IntegrityError, "FOREIGN KEY constraint failed"),
    ("publish", PermissionError, "archive publish failure"),
    ("collision", FileExistsError, None),
    pytest.param("archive directory", OSError, "directory sync failure", marks=requires_directory_fsync),
    pytest.param("parent directory", OSError, "directory sync failure", marks=requires_directory_fsync),
])
def test_archive_failure_rolls_back_and_retries(tmp_path, monkeypatch, failure_stage, error_type, message):
    db = Database(str(tmp_path / "agent_gate.db"))
    db.init_schema()
    repo = Repository(db)
    agent_id = repo.get_or_create_agent("opendesk", "host")
    repo.get_or_create_session("s1", agent_id)
    call_ids = [repo.insert_tool_call("s1", _record(), _moss()) for _ in range(3)]
    for call_id in call_ids:
        repo.insert_system_snapshot("s1", call_id, {})
    conn = db._get_connection()
    archive_dir = repo.archive_dir()
    archive_dir.mkdir()
    old_archive = archive_dir / "tool_calls-2000-01-01T00-00-00-000000Z.jsonl.gz"
    old_content = gzip.compress(b'{"id": 100}\n')
    if failure_stage != "collision":
        old_archive.write_bytes(old_content)

    with monkeypatch.context() as patch:
        if failure_stage == "update":
            conn.execute("""CREATE TRIGGER archive_failure BEFORE UPDATE OF tool_call_count ON sessions
                            BEGIN SELECT RAISE(ABORT, 'archive count update failure'); END""")
        elif failure_stage == "commit":
            conn.executescript("""CREATE TABLE archive_fault (
                tool_call_id INTEGER REFERENCES tool_calls(id) DEFERRABLE INITIALLY DEFERRED
            );
            CREATE TRIGGER archive_failure AFTER DELETE ON tool_calls
            BEGIN INSERT INTO archive_fault VALUES (OLD.id); END;""")
        elif failure_stage == "publish":
            def fail_publish(*_):
                raise PermissionError("archive publish failure")

            patch.setattr(repository_module, "publish_tool_archive", fail_publish)
        elif failure_stage == "collision":
            real_publish = repository_module.publish_tool_archive

            def publish_after_collision(source, target):
                assert target == old_archive
                assert not old_archive.exists()
                old_archive.write_bytes(old_content)
                real_publish(source, target)

            fixed_time = datetime(2000, 1, 1, tzinfo=timezone.utc)
            patch.setattr(repository_module, "datetime", SimpleNamespace(now=lambda _: fixed_time))
            patch.setattr(repository_module, "publish_tool_archive", publish_after_collision)
        else:
            real_fsync = os.fsync
            directory = archive_dir if failure_stage == "archive directory" else archive_dir.parent

            def fail_directory_sync(fd):
                if os.path.samestat(os.fstat(fd), directory.stat()):
                    raise OSError("directory sync failure")
                real_fsync(fd)

            patch.setattr(os, "fsync", fail_directory_sync)

        with pytest.raises(error_type, match=message):
            repo.archive_old_records(keep=1)

    assert not conn.in_transaction
    assert [row[0] for row in db.execute("SELECT id FROM tool_calls ORDER BY id")] == call_ids
    assert [row[0] for row in db.execute("SELECT tool_call_id FROM system_snapshots ORDER BY id")] == call_ids
    assert repo.get_session("s1")["tool_call_count"] == 3
    assert set(archive_dir.glob("*.jsonl.gz")) == {old_archive}
    assert not list(archive_dir.glob("*.tmp"))
    assert old_archive.read_bytes() == old_content

    with closing(sqlite3.connect(db.db_path, timeout=0.1)) as other, other:
        other.execute("INSERT INTO sessions (id, agent_id) VALUES ('continued', ?)", (agent_id,))
        other.execute("DROP TRIGGER IF EXISTS archive_failure")

    archived, path = repo.archive_old_records(keep=1)
    assert archived == 2
    assert [row[0] for row in db.execute("SELECT id FROM tool_calls")] == call_ids[-1:]
    assert db.execute("PRAGMA foreign_key_check").fetchall() == []
    assert set(archive_dir.glob("*.jsonl.gz")) == {old_archive, Path(path)}
    assert not list(archive_dir.glob("*.tmp"))
    with gzip.open(path, "rt", encoding="utf-8") as archive:
        rows = [json.loads(line) for line in archive]
    assert [row["id"] for row in rows] == call_ids[:2]
    assert [[snapshot["tool_call_id"] for snapshot in row["system_snapshots"]] for row in rows] == [
        [call_id] for call_id in call_ids[:2]
    ]
    db.close()


def test_archive_two_databases_cannot_both_publish_same_name(tmp_path, monkeypatch):
    databases = []
    for name in ("first", "second"):
        db = Database(str(tmp_path / f"{name}.db"))
        databases.append(db)
        db.init_schema()
        repo = Repository(db)
        agent_id = repo.get_or_create_agent("opendesk", "host")
        repo.get_or_create_session("s1", agent_id)
        for _ in range(2):
            repo.insert_tool_call("s1", _record(command=name), _moss())

    fixed_time = datetime(2000, 1, 1, tzinfo=timezone.utc)
    monkeypatch.setattr(repository_module, "datetime", SimpleNamespace(now=lambda _: fixed_time))
    first_staged, finish_first, second_started = Event(), Event(), Event()
    real_fsync = os.fsync

    def pause_first_sync(fd):
        real_fsync(fd)
        if stat.S_ISREG(os.fstat(fd).st_mode) and not first_staged.is_set():
            first_staged.set()
            assert finish_first.wait(5)

    def archive_second():
        second_started.set()
        return Repository(databases[1]).archive_old_records(keep=1)

    monkeypatch.setattr(os, "fsync", pause_first_sync)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(Repository(databases[0]).archive_old_records, 1)
        try:
            assert first_staged.wait(5)
            second = pool.submit(archive_second)
            assert second_started.wait(5)
            with pytest.raises(TimeoutError):
                second.result(timeout=0.2)
        finally:
            finish_first.set()
        count, path = first.result(timeout=5)
        assert count == 1
        with pytest.raises(FileExistsError):
            second.result(timeout=5)

    with gzip.open(path, "rt", encoding="utf-8") as archive:
        assert [json.loads(line)["command"] for line in archive] == ["first"]
    assert [db.execute("SELECT COUNT(*) FROM tool_calls").fetchone()[0] for db in databases] == [1, 2]
    for db in databases:
        db.close()


def _pause_archive_after_staging(db_path, ready):
    real_fsync = os.fsync

    def pause_after_staging(fd):
        real_fsync(fd)
        if stat.S_ISREG(os.fstat(fd).st_mode):
            ready.send(True)
            signal.pause()

    os.fsync = pause_after_staging
    db = Database(db_path)
    Repository(db).archive_old_records(keep=1)


@pytest.mark.skipif(os.name != "posix", reason="requires a POSIX subprocess and SIGKILL")
def test_maintenance_reaps_stage_only_after_archive_writer_exits(tmp_path, monkeypatch):
    from agent_gate.shared.storage import db as db_module

    db = Database(str(tmp_path / "agent_gate.db"))
    db.init_schema()
    repo = Repository(db)
    agent_id = repo.get_or_create_agent("opendesk", "host")
    repo.get_or_create_session("s1", agent_id)
    for _ in range(2):
        call_id = repo.insert_tool_call("s1", _record(), _moss())
        repo.insert_system_snapshot("s1", call_id, {})
    db.close()

    archive_dir = repo.archive_dir()
    archive_dir.mkdir()
    legacy = archive_dir / ".tool_calls-untracked.tmp"
    legacy.write_bytes(b"unknown owner")
    monkeypatch.setattr(db_module, "_db", db)
    for name in ("ARCHIVE_THRESHOLD", "ARCHIVE_THRESHOLD_MB", "PROXY_ARCHIVE_THRESHOLD"):
        monkeypatch.setenv(f"AGENT_GATE_{name}", "0")

    ctx = multiprocessing.get_context("spawn")
    ready, child_ready = ctx.Pipe(duplex=False)
    writer = ctx.Process(target=_pause_archive_after_staging, args=(db.db_path, child_ready))
    writer.start()
    child_ready.close()
    with ready, ThreadPoolExecutor(max_workers=1) as pool:
        try:
            assert ready.poll(5) and ready.recv()
            (staged,) = archive_dir.glob(".tool_calls-v2-*.tmp")
            cleanup = pool.submit(run_storage_maintenance)
            try:
                cleanup.result(timeout=0.2)
            except TimeoutError:
                pass
            assert staged.is_file()
        finally:
            writer.kill()
            writer.join(5)

        assert writer.exitcode == -signal.SIGKILL
        assert cleanup.result(timeout=5)["skipped"] == "disabled"

    assert run_storage_maintenance()["skipped"] == "disabled"
    assert set(archive_dir.iterdir()) == {legacy}
    assert legacy.read_bytes() == b"unknown owner"
    assert db.execute("SELECT COUNT(*) FROM tool_calls").fetchone()[0] == 2
    assert db.execute("SELECT COUNT(*) FROM system_snapshots").fetchone()[0] == 2
    assert repo.archive_old_records(keep=1)[0] == 1
    db.close()


def test_archive_noop_when_below_keep(tmp_path):
    db = Database(str(tmp_path / "agent_gate.db"))
    db.init_schema()
    repo = Repository(db)
    agent_id = repo.get_or_create_agent("opendesk", "host", "0.1.0")
    repo.get_or_create_session("s1", agent_id)
    repo.insert_tool_call("s1", _record(), _moss())
    archived, file_path = repo.archive_old_records(keep=100)
    assert archived == 0
    assert file_path == ""
    assert repo.get_storage_stats()["toolCalls"] == 1
    db.close()


def test_clip_text_enforces_utf8_byte_budget():
    value = "你" * 80
    out = clip_text(value, 100)
    assert out.startswith("你" * 33 + "…[truncated 141B sha256:")
    assert len(out.split("…[truncated", 1)[0].encode("utf-8")) <= 100


def test_degraded_unicode_fields_follow_byte_limits():
    out = degrade_record(_record(
        command="查" * 1000, action_detail="读" * 1000, reason="因" * 1000,
    ))
    assert len(out["command"].split("…[degraded]", 1)[0].encode()) <= 512
    assert len(out["action_detail"].encode()) <= 512
    assert len(out["reason"].encode()) <= 256


@pytest.mark.parametrize("degraded", [False, True])
def test_repository_guards_moss_reason_before_persisting(monkeypatch, tmp_path, degraded):
    from agent_gate.shared.storage import record_guard
    import json

    monkeypatch.setattr(record_guard, "should_degrade_writes", lambda _: degraded)
    db = Database(str(tmp_path / "guard.db"))
    db.init_schema()
    repo = Repository(db)
    aid = repo.get_or_create_agent("test", "host", "1.0")
    repo.get_or_create_session("guarded", aid)
    reason = "原因" * 3000
    repo.insert_tool_call(
        "guarded", _record(description="diagnostic context"),
        {**_moss(), "reason": reason},
    )
    row = repo.get_session_traces("guarded")[0]
    if degraded:
        assert len(row["reason"].encode()) <= 256
        assert row["description"] == ""
    else:
        assert "[truncated" in row["reason"]
        assert len(row["reason"].split("…[truncated", 1)[0].encode()) <= 4096
        assert row["description"] == "diagnostic context"
    # The original structured result remains available for auditing.
    assert json.loads(row["moss_response"])["reason"] == reason
    db.close()


def test_archive_keep_bytes_reduces_keep_count(tmp_path):
    """大内容场景：字节超限时保留条数要低于 keep。"""
    db = Database(str(tmp_path / "bytes.db"))
    db.init_schema()
    repo = Repository(db)
    agent_id = repo.get_or_create_agent("opendesk", "host", "0.1.0")
    repo.get_or_create_session("s1", agent_id)
    for i in range(20):
        repo.insert_tool_call("s1", _record(command=("x" * 2000) + f"-{i}"), _moss())

    archived, _ = repo.archive_old_records(keep=6, keep_bytes=1)
    assert archived > 0
    assert repo.get_storage_stats()["toolCalls"] < 6
    db.close()


def test_cleanup_archives_by_size_and_age_disabled(tmp_path):
    """默认只按大小清理；max_age_days=0 不按时间删除。"""
    db = Database(str(tmp_path / "cleanup.db"))
    db.init_schema()
    repo = Repository(db)
    archive_dir = repo.archive_dir()
    archive_dir.mkdir(parents=True, exist_ok=True)
    (archive_dir / "old.jsonl.gz").write_bytes(b"x" * 1024)
    (archive_dir / "new.jsonl.gz").write_bytes(b"y" * 1024)

    # 不按时间删：即使文件很老也保留
    old = archive_dir / "old.jsonl.gz"
    os.utime(old, (1, 1))
    cleanup = repo.cleanup_archives(max_bytes=1_000_000, max_age_days=0)
    assert cleanup["deleted"] == 0
    assert old.exists()

    # 按大小删：只留不超过 max_bytes 的最新文件
    cleanup = repo.cleanup_archives(max_bytes=1024, max_age_days=0)
    assert cleanup["deleted"] == 1
    assert cleanup["files"] == 1
    assert cleanup["bytes"] <= 1024
    db.close()
