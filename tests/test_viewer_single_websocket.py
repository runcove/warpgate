import ssl
import time
from uuid import uuid4

import pytest
import requests
from websocket import (
    WebSocketBadStatusException,
    WebSocketConnectionClosedException,
    WebSocketTimeoutException,
    create_connection,
)

from .api_client import admin_client, sdk
from .conftest import WarpgateProcess
from .test_http_common import *  # noqa

BUSY_BODY = "A viewer is already connected to this desktop."


def _options(echo_server_port, **extra):
    return sdk.TargetOptions(
        sdk.TargetOptionsTargetHTTPOptions(
            kind="Http",
            headers={},
            url=f"http://localhost:{echo_server_port}",
            tls=sdk.Tls(mode=sdk.TlsMode.DISABLED, verify=False),
            **extra,
        )
    )


def _create_user(api, role):
    user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
    api.create_password_credential(user.id, sdk.NewPasswordCredential(password="123"))
    api.add_user_role(user.id, role.id)
    return user


def _login_cookie(url, user):
    session = requests.Session()
    session.verify = False
    response = session.post(
        f"{url}/@warpgate/api/auth/login",
        json={"username": user.username, "password": "123"},
    )
    assert response.status_code // 100 == 2
    return "; ".join(f"{k}={v}" for k, v in session.cookies.get_dict().items())


def _connect(wg, target, cookie, path="/socket"):
    return create_connection(
        f"wss://localhost:{wg.http_port}{path}?warpgate-target={target.name}",
        cookie=cookie,
        sslopt={"cert_reqs": ssl.CERT_NONE},
    )


def _wait_closed(ws, timeout=10):
    ws.settimeout(0.25)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if ws.recv() == "":
                return True
        except WebSocketConnectionClosedException:
            return True
        except WebSocketTimeoutException:
            continue
    return False


def _setup(echo_server_port, wg, users=1):
    url = f"https://localhost:{wg.http_port}"
    with admin_client(url) as api:
        role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
        created = [_create_user(api, role) for _ in range(users)]
        target = api.create_target(
            sdk.TargetDataRequest(
                name=f"desktop-{uuid4()}",
                require_approval=False,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=_options(echo_server_port, single_websocket=True),
            )
        )
        api.add_target_role(target.id, role.id)
    return url, role, created, target


class TestViewerSingleWebsocket:
    def test_second_user_gets_409(
        self, echo_server_port, shared_wg: WarpgateProcess
    ):
        url, _role, (alice, bob), target = _setup(echo_server_port, shared_wg, users=2)
        first = _connect(shared_wg, target, _login_cookie(url, alice))
        first.send("hello")
        assert first.recv() == "hello"

        with pytest.raises(WebSocketBadStatusException) as refused:
            _connect(shared_wg, target, _login_cookie(url, bob))
        assert refused.value.status_code == 409
        assert BUSY_BODY in str(refused.value.resp_body)

        # The holder is untouched.
        first.send("still here")
        assert first.recv() == "still here"
        first.close()

    def test_other_path_spelling_does_not_get_a_slot(
        self, echo_server_port, shared_wg: WarpgateProcess
    ):
        url, _role, (alice, bob), target = _setup(echo_server_port, shared_wg, users=2)
        first = _connect(shared_wg, target, _login_cookie(url, alice))
        first.send("a")
        assert first.recv() == "a"

        bob_cookie = _login_cookie(url, bob)
        for path in ["//socket", "/socket/", "/%73ocket", "/socket;x=1", "/other"]:
            with pytest.raises(WebSocketBadStatusException) as refused:
                _connect(shared_wg, target, bob_cookie, path)
            assert refused.value.status_code == 409, path
            assert BUSY_BODY in str(refused.value.resp_body), path
        first.close()

    def test_same_user_reload_takes_over(
        self, echo_server_port, shared_wg: WarpgateProcess
    ):
        url, _role, (alice,), target = _setup(echo_server_port, shared_wg)
        cookie = _login_cookie(url, alice)
        old = _connect(shared_wg, target, cookie)
        old.send("old")
        assert old.recv() == "old"

        new = _connect(shared_wg, target, cookie)
        new.send("new")
        assert new.recv() == "new"

        assert _wait_closed(old)
        new.close()

    def test_close_then_reconnect(
        self, echo_server_port, shared_wg: WarpgateProcess
    ):
        url, _role, (alice, bob), target = _setup(echo_server_port, shared_wg, users=2)
        first = _connect(shared_wg, target, _login_cookie(url, alice))
        first.send("a")
        assert first.recv() == "a"
        first.close()

        # The slot frees once the proxy sees the close; another user may then
        # take it.
        deadline = time.monotonic() + 10
        while True:
            try:
                second = _connect(shared_wg, target, _login_cookie(url, bob))
                break
            except WebSocketBadStatusException:
                assert time.monotonic() < deadline
                time.sleep(0.25)
        second.send("b")
        assert second.recv() == "b"
        second.close()

    def test_role_removal_ends_the_socket_and_frees_the_slot(
        self, echo_server_port, shared_wg: WarpgateProcess
    ):
        url, role, (alice, bob), target = _setup(echo_server_port, shared_wg, users=2)
        first = _connect(shared_wg, target, _login_cookie(url, alice))
        first.send("a")
        assert first.recv() == "a"

        with admin_client(url) as api:
            api.delete_user_role(alice.id, role.id)

        assert _wait_closed(first)

        deadline = time.monotonic() + 10
        while True:
            try:
                second = _connect(shared_wg, target, _login_cookie(url, bob))
                break
            except WebSocketBadStatusException:
                assert time.monotonic() < deadline
                time.sleep(0.25)
        second.close()

    def test_silent_socket_stays_open(
        self, echo_server_port, shared_wg: WarpgateProcess
    ):
        url, _role, (alice,), target = _setup(echo_server_port, shared_wg)
        ws = _connect(shared_wg, target, _login_cookie(url, alice))
        ws.send("a")
        assert ws.recv() == "a"

        ws.settimeout(0.5)
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            try:
                ws.recv()
                pytest.fail("the silent socket received or lost its connection")
            except WebSocketTimeoutException:
                continue

        ws.send("b")
        ws.settimeout(5)
        assert ws.recv() == "b"
        ws.close()

    def test_path_allowlist_refuses_other_paths(
        self, echo_server_port, shared_wg: WarpgateProcess
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
            user = _create_user(api, role)
            target = api.create_target(
                sdk.TargetDataRequest(
                    name=f"desktop-{uuid4()}",
                    require_approval=False,
                    ticket_requests_disabled=False,
                    ticket_require_approval=False,
                    options=_options(
                        echo_server_port,
                        path_allowlist=["/socket"],
                        websocket_paths=["/socket"],
                    ),
                )
            )
            api.add_target_role(target.id, role.id)

        cookie = _login_cookie(url, user)
        for path in ["/screenshot", "//socket", "/socket/"]:
            response = requests.get(
                f"{url}{path}?warpgate-target={target.name}",
                headers={"Cookie": cookie},
                verify=False,
            )
            assert response.status_code == 403, path
            assert response.text == "This path is not served for this target."

        # A cookie-carrying POST with no Origin is refused by the target
        # origin check, before the allowlist sees it.
        response = requests.post(
            f"{url}/socket?warpgate-target={target.name}",
            headers={"Cookie": cookie},
            verify=False,
        )
        assert response.status_code == 403

        # From the target's own origin it reaches the allowlist, which forwards
        # only GET and HEAD.
        response = requests.post(
            f"{url}/socket?warpgate-target={target.name}",
            headers={"Cookie": cookie, "Origin": url, "Sec-Fetch-Site": "same-origin"},
            verify=False,
        )
        assert response.status_code == 405
        assert response.text == "This method is not served for this target."

        ws = _connect(shared_wg, target, cookie)
        ws.send("a")
        assert ws.recv() == "a"
        ws.close()

    def test_public_target_cannot_be_single_websocket(
        self, echo_server_port, shared_wg: WarpgateProcess
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            with pytest.raises(sdk.ApiException) as refused:
                api.create_target(
                    sdk.TargetDataRequest(
                        name=f"desktop-{uuid4()}",
                        require_approval=False,
                        ticket_requests_disabled=False,
                        ticket_require_approval=False,
                        options=_options(
                            echo_server_port, public=True, single_websocket=True
                        ),
                    )
                )
            assert refused.value.status == 400
