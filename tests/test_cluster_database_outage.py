import logging
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .test_cluster_session_close import _live_ssh_session_id
from .test_ssh_proto import common_args, setup_user_and_target
from .util import alloc_port, own_database_url, poll, read_until, target_host, wait_port

# A node compares its live sessions with the database every 15 s. The rest is
# for a check that was under way when the database came back, and a slow machine.
CLOSED_WITHIN_S = 30


class DatabaseLink:
    """One node's way to the database: a relay that can go silent. While it is
    cut nothing is answered and nothing is closed, as with a broken network
    path, so the node has to notice by itself."""

    def __init__(self, database_port):
        self._database = (target_host(database_port), database_port)
        self._up = threading.Event()
        self._up.set()
        self.port = alloc_port()
        self._listener = socket.create_server(("127.0.0.1", self.port), backlog=128)
        # Left to end with the test process: the node still needs the database
        # to sign off when the fixtures stop it, after the test.
        threading.Thread(target=self._accept, daemon=True).start()

    def cut(self):
        self._up.clear()

    def restore(self):
        self._up.set()

    def _accept(self):
        while True:
            client, _ = self._listener.accept()
            threading.Thread(target=self._serve, args=(client,), daemon=True).start()

    def _serve(self, client):
        self._up.wait()
        try:
            database = socket.create_connection(self._database)
        except OSError:
            client.close()
            return
        for source, sink in ((client, database), (database, client)):
            threading.Thread(
                target=self._pump, args=(source, sink), daemon=True
            ).start()

    def _pump(self, source, sink):
        try:
            while data := source.recv(65536):
                self._up.wait()
                sink.sendall(data)
        except OSError:
            pass
        for s in (source, sink):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def _query(database_url, sql):
    return subprocess.run(
        ["psql", database_url, "-v", "ON_ERROR_STOP=1", "-Atc", sql],
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
    ).stdout.strip()


def _open_session(processes, node, login, timeout, password=None):
    """An SSH session that lasts until it is closed and repeats what it is sent."""
    marker = f"cluster-{uuid4().hex}"
    client = processes.start_ssh_client(
        f"{login}@localhost",
        "-p",
        str(node.ssh_port),
        "-tt",
        *(common_args if password else ["-i", "/dev/null"]),
        f"echo {marker}; cat",
        password=password,
    )
    output = read_until(client.stdout, marker.encode(), time.monotonic() + timeout)
    assert marker.encode() in output, "marker never appeared in session output"
    return client


def _answers(client):
    """Whether the session still carries data to the target and back."""
    token = uuid4().hex.encode()
    try:
        client.stdin.write(token + b"\n")
        client.stdin.flush()
    except OSError:
        return False
    return token in read_until(client.stdout, token, time.monotonic() + 10)


class _Ending:
    """Notes when a session ends, also while nobody waits for it."""

    def __init__(self, client):
        self._client = client
        self._ended = threading.Event()
        threading.Thread(target=self._wait, daemon=True).start()

    def _wait(self):
        self._client.wait()
        self.at = time.monotonic()
        self._ended.set()

    def assert_closed(self, since, what, taken_away_at=None):
        """Closed in time after `since`. The log tells from when on: a session
        that had ended before says nothing about how fast the node is."""
        left = since + CLOSED_WITHIN_S - time.monotonic()
        if not self._ended.wait(max(left, 0)):
            pytest.fail(f"{what} was still open {CLOSED_WITHIN_S} s later")
        if taken_away_at is not None:
            assert self.at >= taken_away_at, f"{what} had ended before the deletion"
            logging.info("%s: closed %.1f s after it", what, self.at - taken_away_at)
        if self.at < since:
            logging.warning("%s: closed %.1f s too early", what, since - self.at)
        else:
            logging.info("%s: closed %.1f s later", what, self.at - since)


class Test:
    # 20 s is less than the 30 s after which the other nodes count a silent node
    # as gone, 60 s is more.
    @pytest.mark.parametrize("outage_s", [20, 60])
    @pytest.mark.parametrize("reachable", [True, False], ids=["direct", "no-direct"])
    def test_access_taken_away_during_outage(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        outage_s,
        reachable,
    ):
        """Two nodes on one Postgres. Node A loses the database for a while,
        and meanwhile node B deletes a ticket and a user with sessions on A.
        Without `reachable`, B cannot call A, so A learns of it only from the
        database."""
        database_port = processes.start_postgres_server()
        database_url = own_database_url("postgres", database_port)
        link = DatabaseLink(database_port)
        database_name = database_url.rsplit("/", 1)[1]

        env = {}
        if not reachable:
            # Nothing listens there
            env["WARPGATE_PEER_ADDRESS"] = f"127.0.0.1:{alloc_port()}"
        node_a = processes.start_wg(
            database_url=f"postgres://user:123@127.0.0.1:{link.port}/{database_name}",
            env=env,
        )
        wait_port(node_a.http_port, for_process=node_a.process, recv=False)
        node_b = processes.start_wg(
            share_with=node_a, config_patch={"database_url": database_url}
        )
        wait_port(node_b.http_port, for_process=node_b.process, recv=False)
        url_b = f"https://localhost:{node_b.http_port}"
        address_a = env.get("WARPGATE_PEER_ADDRESS", f"127.0.0.1:{node_a.http_port}")

        def last_seen():
            return _query(
                database_url,
                f"SELECT last_seen FROM nodes WHERE address = '{address_a}'",
            )

        # Three users with a session each on node A: one through a ticket, one
        # whose user goes, one whose access stays.
        ticket_user, ssh_target = setup_user_and_target(
            processes, node_a, wg_c_ed25519_pubkey
        )
        ssh_port = ssh_target.options.actual_instance.port
        leaving_user, leaving_target = setup_user_and_target(
            processes, node_a, wg_c_ed25519_pubkey, ssh_port=ssh_port
        )
        staying_user, staying_target = setup_user_and_target(
            processes, node_a, wg_c_ed25519_pubkey, ssh_port=ssh_port
        )
        with admin_client(url_b) as api:
            ticket = api.create_ticket(
                sdk.CreateTicketRequest(
                    username=ticket_user.username, target_name=ssh_target.name
                )
            )
        staying_login = f"{staying_user.username}:{staying_target.name}"
        by_ticket = _open_session(processes, node_a, f"ticket-{ticket.secret}", timeout)
        leaving = _open_session(
            processes,
            node_a,
            f"{leaving_user.username}:{leaving_target.name}",
            timeout,
            password="123",
        )
        staying = _open_session(
            processes, node_a, staying_login, timeout, password="123"
        )
        session_ids = {
            user.username: poll(lambda: _live_ssh_session_id(url_b, user.username))
            for user in (ticket_user, leaving_user, staying_user)
        }
        assert all(session_ids.values()), "a session is not visible from node B"

        def ended_in_database(user):
            with admin_client(url_b) as api:
                return api.get_session(session_ids[user.username]).ended is not None

        # Right after a heartbeat, so that the short outage stays below 30 s of
        # silence whatever the phase of the heartbeat.
        before = last_seen()
        assert before, "node A is not registered"
        beat = poll(lambda: (now := last_seen()) != before and now, deadline_s=20)
        assert beat, "node A sent no heartbeat"
        endings = {
            user.username: _Ending(client)
            for user, client in (
                (ticket_user, by_ticket),
                (leaving_user, leaving),
                (staying_user, staying),
            )
        }
        link.cut()
        cut_at = time.monotonic()
        taken_away_at = {}

        def take_away(what, user, delete):
            started = taken_away_at[user.username] = time.monotonic()
            with admin_client(url_b) as api:
                delete(api)
            logging.info("%s: deleted in %.1f s", what, time.monotonic() - started)

        def gone(user):
            with admin_client(url_b) as api:
                if user is ticket_user:
                    return ticket.ticket.id not in [t.id for t in api.get_tickets()]
                return user.id not in [u.id for u in api.get_users()]

        # In the background: node B answers only after it has waited for the
        # silent node A, which can take longer than the short outage
        background = ThreadPoolExecutor()
        removals = [
            background.submit(
                take_away,
                "ticket",
                ticket_user,
                lambda api: api.delete_ticket(ticket.ticket.id),
            )
        ]
        if outage_s == 60:
            # Node B counts A as gone and ends its sessions in the database.
            # Only then does the user go: B finds no open session any more.
            assert poll(
                lambda: ended_in_database(staying_user),
                deadline_s=cut_at + 55 - time.monotonic(),
            ), "node B did not end the silent node's sessions"
            assert ended_in_database(leaving_user)
        removals.append(
            background.submit(
                take_away,
                "user",
                leaving_user,
                lambda api: api.delete_user(leaving_user.id),
            )
        )
        for user in (ticket_user, leaving_user):
            assert poll(
                lambda: gone(user), deadline_s=cut_at + outage_s - time.monotonic()
            ), "node B did not delete it during the outage"
        time.sleep(max(cut_at + outage_s - time.monotonic(), 0))

        assert last_seen() in ("", beat), "node A reached the database while cut off"
        assert _answers(staying), "the staying session broke during the outage"

        link.restore()
        restored_at = time.monotonic()
        for user, what in (
            (ticket_user, "the session of the deleted ticket"),
            (leaving_user, "the session of the deleted user"),
        ):
            endings[user.username].assert_closed(
                restored_at, what, taken_away_at[user.username]
            )
        for removal in removals:
            removal.result(timeout=30)

        if outage_s == 20:
            # Longer than the check of all live sessions takes to come round
            time.sleep(max(restored_at + CLOSED_WITHIN_S - time.monotonic(), 0))
            assert _answers(staying), "the staying session was closed"
            assert not ended_in_database(staying_user)
        else:
            # Its row was ended while A was silent, so it goes too, and the
            # user signs in again
            endings[staying_user.username].assert_closed(
                restored_at, "the staying session"
            )
            staying = _open_session(
                processes, node_a, staying_login, timeout, password="123"
            )
            assert _answers(staying)

        # Both nodes work together again
        assert poll(
            lambda: last_seen() not in ("", beat), deadline_s=30
        ), "node A did not register again"
        ending = _Ending(staying)
        started = time.monotonic()
        take_away(
            "user after the outage",
            staying_user,
            lambda api: api.delete_user(staying_user.id),
        )
        ending.assert_closed(started, "a session after the outage")
