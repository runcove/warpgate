"""Loopback mode (`http.plain_http_on_loopback`).

Warpgate serves plain HTTP on 127.0.0.1. A state-changing request or
websocket upgrade, to Warpgate itself or to a proxied target, that carries
the session cookie must come from Warpgate's own origin: an `Origin` equal to
`http://127.0.0.1:<port>`, or without one `Sec-Fetch-Site: same-origin` or
`none`. Requests without the session cookie (admin tokens) are not checked. HTTP targets may be
reached through a Unix socket in a private directory.

Connections are also checked to come from the OS account Warpgate runs as;
these tests talk to Warpgate as that account, so every connection here passes
that check. Loopback mode refuses to run as root, so when the tests run as
root (as in CI) this Warpgate runs as an unprivileged account
(`SERVING_UID`) and each test switches its own effective uid to that account
while it talks to it.
"""

import contextlib
import http.client
import http.server
import json
import os
import shutil
import socketserver
import tempfile
import threading
from uuid import uuid4

import pytest
import requests
from websocket import WebSocketBadStatusException, create_connection

from .conftest import ProcessManager
from .test_http_common import *  # noqa
from .test_http_handoff import (
    KEY_COOKIE_PATHS,
    raw_request,
    recording_app,
    requests_with_the_key,
)
from .util import alloc_port, wait_port

ADMIN_TOKEN = {"X-Warpgate-Token": "token-value"}

# The account this Warpgate runs as when the tests run as root: `nobody`.
# Without root the tests and Warpgate share the tests' own account.
SERVING_UID = 65534 if os.geteuid() == 0 else None


@contextlib.contextmanager
def _as_serving_account():
    """Runs the block with the effective uid and gid of `SERVING_UID`, so the
    sockets and files it creates belong to the account Warpgate serves; a
    no-op when the tests do not run as root. The real uid stays root's, so
    root is restored afterwards."""
    if SERVING_UID is None:
        yield
        return
    os.setegid(SERVING_UID)
    try:
        os.seteuid(SERVING_UID)
        try:
            yield
        finally:
            os.seteuid(0)
    finally:
        os.setegid(0)


def _give_to_serving_account(path):
    """Hands `path` to `SERVING_UID` when it was created as root."""
    if SERVING_UID is not None and os.geteuid() == 0:
        os.chown(path, SERVING_UID, SERVING_UID)


def _start_loopback_wg(
    processes: ProcessManager, serve_unbound_http_targets=True, **config
):
    port = alloc_port()
    wg = processes.start_wg(
        http_port=port,
        run_as=SERVING_UID,
        config_patch={
            "http": {
                "listen": f"127.0.0.1:{port}",
                "plain_http_on_loopback": True,
                # Most echo targets have no hostname and are opened by name.
                "serve_unbound_http_targets": serve_unbound_http_targets,
            },
            **config,
        },
    )
    # Connecting is enough here: the kernel completes the handshake before
    # Warpgate looks at the connection's owner.
    wait_port(port, for_process=wg.process, recv=False)
    return wg


@pytest.fixture(scope="module")
def loopback_wg(processes: ProcessManager):
    yield _start_loopback_wg(processes)


class _UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class _UnixHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps(
            {"path": self.path, "host": self.headers.get("Host")}
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def address_string(self):
        return "unix"

    def log_message(self, *args):
        pass


@pytest.fixture
def unix_app():
    """A tiny HTTP app on a Unix socket in a fresh 0700 directory, both
    owned by the account Warpgate runs as."""
    directory = tempfile.mkdtemp(prefix="wg-uds-")
    os.chmod(directory, 0o700)
    _give_to_serving_account(directory)
    path = os.path.join(directory, "app.sock")
    server = _UnixHTTPServer(path, _UnixHandler)
    _give_to_serving_account(path)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield directory, path
    finally:
        server.shutdown()
        server.server_close()
        shutil.rmtree(directory, ignore_errors=True)


class _Setup:
    """A user allowed to reach the targets this setup creates."""

    def __init__(self, port, host="127.0.0.1"):
        self.port = port
        self.url = f"http://{host}:{port}"
        self.origin = self.url
        self.other_origin = f"http://127.0.0.1:{port + 1}"
        self.role = self.admin("POST", "/roles", {"name": f"role-{uuid4()}"}).json()
        self.user = self.admin(
            "POST", "/users", {"username": f"user-{uuid4()}"}
        ).json()
        self.admin(
            "POST",
            f"/users/{self.user['id']}/credentials/passwords",
            {"password": "123"},
        )
        # The endpoint takes an optional JSON body (an expiry); without one
        # it refuses the request for its missing Content-Type.
        self.admin("POST", f"/users/{self.user['id']}/roles/{self.role['id']}", {})

    def admin(self, method, path, body=None, origin=True, expect_ok=True):
        headers = dict(ADMIN_TOKEN)
        if origin:
            headers["Origin"] = self.origin
        response = requests.request(
            method,
            f"{self.url}/@warpgate/admin/api{path}",
            json=body,
            headers=headers,
        )
        if expect_ok:
            assert response.status_code // 100 == 2, (
                f"{method} {path}: {response.status_code} {response.text}"
            )
        return response

    def http_target_body(self, options):
        return {
            "name": f"target-{uuid4()}",
            "require_approval": False,
            "ticket_requests_disabled": False,
            "ticket_require_approval": False,
            "options": {
                "kind": "Http",
                "headers": {},
                "tls": {"mode": "Disabled", "verify": False},
                **options,
            },
        }

    def create_target(self, options):
        target = self.admin("POST", "/targets", self.http_target_body(options)).json()
        self.admin("POST", f"/targets/{target['id']}/roles/{self.role['id']}")
        return target

    def login(self):
        session = requests.Session()
        response = session.post(
            f"{self.url}/@warpgate/api/auth/login",
            json={"username": self.user["username"], "password": "123"},
            headers={"Origin": self.origin, "Sec-Fetch-Site": "same-origin"},
        )
        assert response.status_code // 100 == 2, response.text
        return session

    def start_sign_in(self):
        """The session cookie of a sign-in that still waits for its one-time
        password: a stored session nobody is signed in to."""
        username = f"user-{uuid4()}"
        user = self.admin("POST", "/users", {"username": username}).json()
        self.admin(
            "POST", f"/users/{user['id']}/credentials/passwords", {"password": "123"}
        )
        self.admin(
            "PUT",
            f"/users/{user['id']}",
            {
                "username": username,
                "credential_policy": {"http": ["Password", "Totp"]},
            },
        )
        response = requests.post(
            f"{self.url}/@warpgate/api/auth/login",
            json={"username": username, "password": "123"},
            headers={"Origin": self.origin, "Sec-Fetch-Site": "same-origin"},
        )
        assert response.json()["state"] == "OtpNeeded", response.text
        return response.cookies[SESSION_COOKIE]

    def create_ticket(self, target):
        """The secret of a ticket for one use of `target`."""
        return self.admin(
            "POST",
            "/tickets",
            {
                "username": self.user["username"],
                "target_name": target["name"],
                "number_of_uses": 1,
            },
        ).json()["secret"]


@pytest.fixture
def setup(loopback_wg):
    """Also switches the test to the account Warpgate serves until the test
    ends; the fixtures a test names after `setup` are made as that account."""
    with _as_serving_account():
        yield _Setup(loopback_wg.http_port)


@pytest.fixture
def localhost_setup(processes: ProcessManager):
    """`setup` for a gateway whose `external_host` is `localhost`, reached
    under that name."""
    wg = _start_loopback_wg(processes, external_host="localhost")
    with _as_serving_account():
        yield _Setup(wg.http_port, host="localhost")


@pytest.fixture
def bound_target_setup(processes: ProcessManager):
    """`setup` for a gateway that serves only targets bound to a host, its own
    `external_host` being `127.0.0.1`."""
    wg = _start_loopback_wg(
        processes, serve_unbound_http_targets=False, external_host="127.0.0.1"
    )
    with _as_serving_account():
        yield _Setup(wg.http_port)


def _cookie_header(session):
    return "; ".join(f"{c.name}={c.value}" for c in session.cookies)


SESSION_COOKIE = "warpgate-loopback-session"


def _session_cookies(values):
    return {"Cookie": "; ".join(f"{SESSION_COOKIE}={value}" for value in values)}


def _signed_in_username(setup, values, separate=False):
    """The username of a request with one session cookie per value, in this
    order, in one `Cookie` header or (`separate`) one each; `None` when the
    request has no session, which a signed-in route then answers with 401."""
    pairs = [f"{SESSION_COOKIE}={value}" for value in values]
    headers = pairs if separate else ["; ".join(pairs)]

    def get(path):
        conn = http.client.HTTPConnection("127.0.0.1", setup.port, timeout=15)
        try:
            conn.putrequest("GET", path)
            for header in headers:
                conn.putheader("Cookie", header)
            conn.endheaders()
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    status, body = get("/@warpgate/api/info")
    assert status == 200, status
    username = json.loads(body).get("username")
    if username is None:
        status, _ = get("/@warpgate/api/targets")
        assert status == 401, status
    return username


def _browser_headers(sender, origin, other_origin, mode="cors"):
    if sender == "own":
        return {
            "Origin": origin,
            "Sec-Fetch-Site": "same-origin",
            "Sec-Fetch-Mode": mode,
            "Sec-Fetch-Dest": "empty",
        }
    if sender == "other-port":
        return {
            "Origin": other_origin,
            "Sec-Fetch-Site": "same-site",
            "Sec-Fetch-Mode": mode,
            "Sec-Fetch-Dest": "empty",
        }
    if sender == "same-site-without-origin":
        return {
            "Sec-Fetch-Site": "same-site",
            "Sec-Fetch-Mode": mode,
            "Sec-Fetch-Dest": "empty",
        }
    return {}


class TestHTTPLoopbackMode:
    def test_the_handoff_path_never_reaches_the_target(self, setup):
        with recording_app() as (port, seen):
            target = setup.create_target({"url": f"http://127.0.0.1:{port}"})
            session = setup.login()
            response = session.get(f"{setup.url}/page?warpgate-target={target['name']}")
            assert response.status_code == 200, response.text
            assert seen
            seen.clear()
            for path in KEY_COOKIE_PATHS:
                for prefixed in (path, path.replace("/@", "/_", 1)):
                    for method, headers in requests_with_the_key(_cookie_header(session)):
                        status = raw_request(setup.url, method, prefixed, headers)
                        assert status != 101, (method, prefixed)
                        assert not seen, (method, prefixed, status, seen)

    def test_admin_api_with_a_session_cookie_needs_its_own_origin(self, setup):
        body = {"name": f"role-{uuid4()}"}
        response = setup.admin("POST", "/roles", body, expect_ok=False)
        assert response.status_code // 100 == 2, response.status_code

        # A token client: no cookie, no browser headers.
        response = setup.admin(
            "POST", "/roles", {"name": f"role-{uuid4()}"}, origin=False, expect_ok=False
        )
        assert response.status_code // 100 == 2, response.status_code

        session = setup.login()
        cookie = {"Cookie": _cookie_header(session)}
        for headers in [
            {"Origin": setup.other_origin},
            {"Sec-Fetch-Site": "same-site"},
            {},
        ]:
            response = requests.post(
                f"{setup.url}/@warpgate/admin/api/roles",
                json={"name": f"role-{uuid4()}"},
                headers={**ADMIN_TOKEN, **cookie, **headers},
            )
            assert response.status_code == 403, (headers, response.status_code)

        # Reading is not checked.
        response = requests.get(
            f"{setup.url}/@warpgate/admin/api/roles",
            headers={**ADMIN_TOKEN, "Origin": setup.other_origin},
        )
        assert response.status_code == 200

    @pytest.mark.parametrize(
        "sender,allowed",
        [
            ("own", True),
            ("other-port", False),
            ("same-site-without-origin", False),
            ("no-browser-headers", False),
        ],
    )
    def test_proxied_requests_need_its_own_origin(
        self, setup, echo_server_port, sender, allowed
    ):
        target = setup.create_target({"url": f"http://localhost:{echo_server_port}"})
        session = setup.login()
        # Selecting the target is a read, never checked.
        response = session.get(f"{setup.url}/?warpgate-target={target['name']}")
        assert response.status_code == 200, response.status_code

        headers = _browser_headers(sender, setup.origin, setup.other_origin)
        htmx = {
            "HX-Request": "true",
            "HX-Current-URL": f"{setup.url}/",
        }
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        requests_to_send = [
            ("POST", "/vms/new", {**htmx, "HX-Target": "modal-container", **form}, "name=somevm"),
            ("POST", "/vms/somevm/pause", htmx, None),
            ("POST", "/vms/somevm/start", {}, None),
            ("DELETE", "/vms/somevm", {**htmx, "HX-Target": "modal-container", **form}, "name=somevm"),
        ]
        for method, path, extra, body in requests_to_send:
            response = session.request(
                method, f"{setup.url}{path}", headers={**headers, **extra}, data=body
            )
            if allowed:
                # Whatever the target answers, it was not refused by Warpgate.
                assert response.status_code != 403, (method, path)
            else:
                assert response.status_code == 403, (method, path, response.status_code)

        ws_url = f"ws://127.0.0.1:{setup.port}/socket"
        ws_headers = [
            f"{name}: {value}"
            for name, value in _browser_headers(
                sender, setup.origin, setup.other_origin, mode="websocket"
            ).items()
            if name != "Origin"
        ]
        ws_origin = {
            "own": setup.origin,
            "other-port": setup.other_origin,
        }.get(sender)
        connect = lambda: create_connection(  # noqa: E731
            ws_url,
            cookie=_cookie_header(session),
            header=ws_headers,
            origin=ws_origin,
            suppress_origin=ws_origin is None,
        )
        if allowed:
            ws = connect()
            ws.send("test")
            assert ws.recv() == "test"
            ws.close()
        else:
            with pytest.raises(WebSocketBadStatusException) as refused:
                connect()
            assert refused.value.status_code == 403

    def test_unix_socket_target(self, setup, unix_app):
        directory, path = unix_app
        target = setup.create_target(
            {"url": "http://app.local", "unix_socket": path}
        )
        session = setup.login()
        response = session.get(
            f"{setup.url}/hello?warpgate-target={target['name']}"
        )
        assert response.status_code == 200, response.text
        assert response.json() == {"path": "/hello", "host": "app.local"}

        # A directory open to others is refused at the next request.
        os.chmod(directory, 0o755)
        try:
            response = session.get(f"{setup.url}/hello")
            assert response.status_code == 502, response.status_code
        finally:
            os.chmod(directory, 0o700)

    def test_unix_socket_must_be_absolute(self, setup):
        response = setup.admin(
            "POST",
            "/targets",
            setup.http_target_body(
                {"url": "http://app.local", "unix_socket": "relative/app.sock"}
            ),
            expect_ok=False,
        )
        assert response.status_code == 400, response.status_code

    def test_the_one_valid_session_among_several_cookies_is_used(self, setup):
        name = setup.user["username"]
        a = setup.login().cookies[SESSION_COOKIE]
        b = setup.login().cookies[SESSION_COOKIE]
        assert a != b
        other = [uuid4().hex for _ in range(8)]
        for values, expected in [
            ([a], name),
            ([b], name),
            ([a, other[0]], name),
            ([other[0], a], name),
            ([other[0], a, other[1]], name),
            (["", a], name),
            (["%00", a], name),
            ([a, "%00"], name),
            ([a, a], name),
            ([*other[:7], a], name),
            ([other[0]], None),
            (other[:3], None),
            (["", other[0]], None),
            ([a, b], None),
            ([b, a], None),
            ([a, other[0], b], None),
            ([*other, a], None),
            ([a, *other], None),
            ([a] * 9, None),
        ]:
            for separate in (False, True):
                case = (len(values), values.count(a), values.count(b), separate)
                got = _signed_in_username(setup, values, separate)
                assert got == expected, case
        # Neither session was ended by the refusals.
        assert _signed_in_username(setup, [a]) == name
        assert _signed_in_username(setup, [b]) == name

    def test_a_ticket_link_opened_beside_another_session_cookie_signs_in(
        self, setup, echo_server_port
    ):
        target = setup.create_target({"url": f"http://localhost:{echo_server_port}"})
        unfinished = [setup.start_sign_in() for _ in range(2)]
        for others in (["x"], ["x", "y"], unfinished):
            secret = setup.create_ticket(target)
            response = requests.get(
                f"{setup.url}/some/path?warpgate-ticket={secret}",
                headers=_session_cookies(others),
                allow_redirects=False,
            )
            assert response.status_code // 100 in (2, 3), response.status_code
            new = response.cookies[SESSION_COOKIE]
            for values in ([*others, new], [new, *others]):
                response = requests.get(
                    f"{setup.url}/some/path",
                    headers=_session_cookies(values),
                    allow_redirects=False,
                )
                assert response.status_code == 200, response.status_code
                assert response.json()["path"] == "/some/path"

    def test_the_signed_in_session_is_used_beside_unfinished_sign_ins(self, setup):
        name = setup.user["username"]
        a = setup.login().cookies[SESSION_COOKIE]
        b = setup.login().cookies[SESSION_COOKIE]
        started = setup.start_sign_in()
        other = setup.start_sign_in()
        assert len({a, b, started, other}) == 4
        for values, expected in [
            ([started, a], name),
            ([started, a, other], name),
            ([started, other, a], name),
            ([a, started, "x"], name),
            ([started, other], None),
            ([a, started, b], None),
            ([started, a, b], None),
        ]:
            for case in (values, values[::-1]):
                for separate in (False, True):
                    got = _signed_in_username(setup, case, separate)
                    assert got == expected, (values, case, separate)

        # With nobody signed in, the one stored session goes on: the sign-in
        # still waits for its one-time password.
        for values in ([started], [started, "x"], ["x", started]):
            response = requests.get(
                f"{setup.url}/@warpgate/api/auth/state",
                headers=_session_cookies(values),
            )
            assert response.status_code == 200, (values, response.status_code)
            assert response.json()["state"] == "OtpNeeded", values

    def test_a_ticket_link_opened_on_another_loopback_name_signs_nobody_in(
        self, localhost_setup, echo_server_port
    ):
        setup = localhost_setup
        target = setup.create_target({"url": f"http://localhost:{echo_server_port}"})
        other = f"http://127.0.0.1:{setup.port}"
        navigation = {
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "none",
        }

        def open_link(url, headers):
            """Opens a new ticket's link and then the page again, as one
            browser: the answers, redirects included, and its user."""
            session = requests.Session()
            secret = setup.create_ticket(target)
            first = session.get(
                f"{url}/some/path?warpgate-ticket={secret}", headers=headers
            )
            again = session.get(f"{url}/some/path", headers=headers)
            info = session.get(f"{url}/@warpgate/api/info").json()
            statuses = [r.status_code for r in (*first.history, first, again)]
            return statuses, info.get("username")

        # A page load is first sent on to the address without the ticket.
        assert open_link(other, {}) == ([401, 401], None)
        assert open_link(other, navigation) == ([303, 401, 401], None)

        # On the gateway's own name such a link signs in.
        name = setup.user["username"]
        assert open_link(setup.url, {}) == ([200, 200], name)
        assert open_link(setup.url, navigation) == ([303, 200, 200], name)

    @pytest.mark.parametrize(
        "headers",
        [
            {},
            {
                "Sec-Fetch-Dest": "document",
                "Sec-Fetch-Mode": "navigate",
                "Sec-Fetch-Site": "none",
            },
        ],
        ids=["plain", "page-load"],
    )
    def test_a_bound_targets_ticket_is_kept_on_another_loopback_name(
        self, bound_target_setup, echo_server_port, headers
    ):
        """A ticket for a target bound to `localhost` does nothing on
        `127.0.0.1`: no session, no cookie, and it can still be used."""
        setup = bound_target_setup
        own = f"localhost:{setup.port}"
        target = setup.create_target(
            {"url": f"http://localhost:{echo_server_port}", "external_host": own}
        )
        secret = setup.create_ticket(target)

        def open_link(host):
            """The answers to the ticket's link, redirects included, and the
            session cookies they set."""
            response = requests.Session().get(
                f"http://{host}/some/path?warpgate-ticket={secret}", headers=headers
            )
            answers = [*response.history, response]
            cookies = [a.cookies.get(SESSION_COOKIE) for a in answers]
            return response.status_code, [c for c in cookies if c]

        assert open_link(f"127.0.0.1:{setup.port}") == (401, [])
        status, cookies = open_link(own)
        assert status == 200
        assert cookies
        # That was its one use.
        assert open_link(own) == (401, [])
