import sqlite3
import time
from uuid import UUID, uuid4

import pytest
import yaml

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .test_ssh_proto import common_args, setup_user_and_target
from .util import read_until, wait_port


def _live_ssh_session_id(url, username):
    with admin_client(url) as api:
        for s in api.get_sessions().items:
            if s.ended is None and s.protocol == "SSH" and s.username == username:
                return s.id
    return None


def _poll(fn, deadline_s=15):
    deadline = time.monotonic() + deadline_s
    while time.monotonic() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(0.5)
    return None


class Test:
    def _open_session_on_a_and_find_it_on_b(self, processes, timeout, pubkey):
        # Two nodes on one database. The live session handle exists only on the
        # node that owns the connection (A); closing it from node B must reach A.
        node_a = processes.start_wg()
        wait_port(node_a.http_port, recv=False)
        node_b = processes.start_wg(share_with=node_a)
        wait_port(node_b.http_port, recv=False)

        url_b = f"https://localhost:{node_b.http_port}"

        user, ssh_target = setup_user_and_target(processes, node_a, pubkey)

        # Session on node A that stays open far longer than the test, so only an
        # explicit close (not the command finishing) can end it in-window.
        marker = f"cluster-{uuid4().hex}"
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(node_a.ssh_port),
            "-tt",
            *common_args,
            f"echo {marker}; sleep 3600",
            password="123",
        )
        output = read_until(
            ssh_client.stdout, marker.encode(), time.monotonic() + timeout
        )
        assert marker.encode() in output, "marker never appeared in session output"

        # Discover the live session via node B (shared DB projection).
        session_id = _poll(lambda: _live_ssh_session_id(url_b, user.username))
        assert session_id is not None, "live session not visible from node B"
        return url_b, user, session_id, ssh_client, node_a

    def test_cross_node_session_close(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
    ):
        url_b, _, session_id, ssh_client, _ = self._open_session_on_a_and_find_it_on_b(
            processes, timeout, wg_c_ed25519_pubkey
        )

        # Close it FROM NODE B, which holds no handle for it.
        with admin_client(url_b) as api:
            api.close_session(session_id)

        # The closed handle drops the client connection quickly (well before the
        # 3600s sleep would end it); a timeout here means the close did not land.
        assert ssh_client.wait(timeout=30) is not None, "session was not closed"

        # And the session is marked ended in the shared DB.
        def ended():
            with admin_client(url_b) as api:
                return api.get_session(session_id).ended is not None

        assert _poll(ended), "session never marked ended after close"

    def test_cross_node_user_deletion_closes_sessions(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
    ):
        url_b, user, _, ssh_client, _ = self._open_session_on_a_and_find_it_on_b(
            processes, timeout, wg_c_ed25519_pubkey
        )

        with admin_client(url_b) as api:
            api.delete_user(user.id)

        assert ssh_client.wait(timeout=30) is not None, "session was not closed"

    def test_session_ended_in_db_is_closed_by_its_own_node(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
    ):
        # What node B's reaper does to a node it believes dead after a database
        # outage: the session's row is ended while node A's live session keeps
        # running. Node A must notice and close the session itself.
        _, _, session_id, ssh_client, node_a = self._open_session_on_a_and_find_it_on_b(
            processes, timeout, wg_c_ed25519_pubkey
        )

        config = yaml.safe_load(node_a.config_path.open())
        database_url = config.get("database_url", "")
        if not database_url.startswith("sqlite:"):
            pytest.skip("ends the row directly, which needs the shared sqlite file")
        db_path = database_url.removeprefix("sqlite://").split("?")[0]
        if not db_path.startswith("/"):
            db_path = str(node_a.config_path.parent / db_path)

        connection = sqlite3.connect(db_path, timeout=10)
        try:
            connection.execute(
                "UPDATE user_sessions"
                " SET ended = strftime('%Y-%m-%d %H:%M:%S', 'now') || '+00:00'"
                " WHERE id = ? OR id = ?",
                (UUID(str(session_id)).bytes, str(session_id)),
            )
            connection.commit()
        finally:
            connection.close()

        # Reconciled on the reaper's 15 s cadence
        assert ssh_client.wait(timeout=60) is not None, "session was not closed"
