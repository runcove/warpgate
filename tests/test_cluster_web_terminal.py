"""Web terminals on another node than the one the browser reaches, with
`step_up_interval.http` set: they can be used, they end with the sign-in they
were opened from and with no other, and signing in as somebody else on the way
through another node goes on."""

import ssl
import time
from base64 import b64decode
from contextlib import contextmanager
from uuid import uuid4

import pyotp
import pytest
import requests
from websocket import create_connection

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .oidc_provider import OidcProvider
from .test_http_handoff import MAIN_HOST
from .test_http_user_auth_oidc import _browser, _resolve_hosts_to_localhost
from .test_web_ssh import (
    _create_session,
    _run_shell_roundtrip,
    _wait_for_close,
    _wait_for_phase,
)
from .util import target_host, wait_port

EMAIL = "user@example.com"
PROVIDER = "test-oidc"


@pytest.fixture(scope="module")
def nodes(processes: ProcessManager):
    """The addresses of two nodes on one database, behind one name."""
    with OidcProvider(EMAIL, time.time()) as provider:
        node_a = processes.start_wg(
            config_patch={
                "external_host": MAIN_HOST,
                "sso_providers": [provider.config(PROVIDER)],
                "step_up_interval": {"http": "1h"},
            }
        )
        wait_port(node_a.http_port, for_process=node_a.process, recv=False)
        node_b = processes.start_wg(share_with=node_a)
        wait_port(node_b.http_port, for_process=node_b.process, recv=False)
        with _resolve_hosts_to_localhost(MAIN_HOST):
            yield tuple(
                f"https://{MAIN_HOST}:{node.http_port}" for node in (node_a, node_b)
            )


@contextmanager
def _user_and_target(processes, nodes, pubkey):
    ssh_port = processes.start_ssh_server(trusted_keys=[pubkey.read_text()])
    wait_port(ssh_port)
    with admin_client(nodes[0]) as api:
        role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
        user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
        api.create_sso_credential(
            user.id, sdk.NewSsoCredential(email=EMAIL, provider=PROVIDER)
        )
        api.add_user_role(user.id, role.id)
        target = api.create_target(
            sdk.TargetDataRequest(
                name=f"ssh-{uuid4()}",
                require_approval=False,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=sdk.TargetOptions(
                    sdk.TargetOptionsTargetSSHOptions(
                        kind="Ssh",
                        allow_insecure_algos=False,
                        host=target_host(ssh_port),
                        port=ssh_port,
                        username="root",
                        auth=sdk.SSHTargetAuth(
                            sdk.SSHTargetAuthSshTargetPublicKeyAuth(kind="PublicKey")
                        ),
                    )
                ),
            )
        )
        api.add_target_role(target.id, role.id)
    try:
        yield user, target
    finally:
        # The next test's user has the same address at the provider.
        with admin_client(nodes[0]) as api:
            api.delete_user(user.id)


def _signed_in(url):
    browser = _browser()
    start = browser.get(f"{url}/@warpgate/api/sso/providers/{PROVIDER}/start")
    assert start.status_code == 200, start.text
    at_provider = requests.get(start.json()["url"], allow_redirects=False)
    back = browser.get(at_provider.headers["location"], allow_redirects=False)
    assert back.status_code // 100 == 3, back.text
    assert "login_error" not in back.headers["location"]
    return browser


def _username(browser, url):
    response = browser.get(f"{url}/@warpgate/api/info")
    assert response.status_code == 200, response.text
    return response.json().get("username")


def _terminal(url, session):
    return f"{url}/@warpgate/api/web-ssh/sessions/{session}"


def _stream(browser, url, session):
    cookie = "; ".join(f"{k}={v}" for k, v in browser.cookies.get_dict().items())
    return create_connection(
        _terminal(url, session).replace("https:", "wss:") + "/stream",
        cookie=cookie,
        timeout=30,
        sslopt={"cert_reqs": ssl.CERT_NONE},
    )


def _is_open(url, session):
    with admin_client(url) as api:
        (found,) = [s for s in api.get_sessions().items if s.id == session]
        return found.ended is None


class Test:
    def test_a_terminal_on_another_node_ends_with_its_own_sign_in(
        self, processes: ProcessManager, nodes, wg_c_ed25519_pubkey, timeout
    ):
        url_a, url_b = nodes
        with _user_and_target(processes, nodes, wg_c_ed25519_pubkey) as (_, target):
            browser, other = _signed_in(url_a), _signed_in(url_a)
            terminal = _create_session(url_a, browser, target)
            others = _create_session(url_a, other, target)

            # Through the other node: each sign-in has its own terminal only.
            assert browser.get(_terminal(url_b, terminal)).status_code == 200
            assert other.get(_terminal(url_b, terminal)).status_code == 404
            ws = _stream(browser, url_b, terminal)
            others_ws = _stream(other, url_b, others)
            try:
                deadline = time.time() + timeout
                _wait_for_phase(ws, "connected", deadline)
                _wait_for_phase(others_ws, "connected", deadline)
                _run_shell_roundtrip(ws, deadline)

                response = browser.post(f"{url_b}/@warpgate/api/auth/logout")
                assert response.status_code // 100 == 2, response.text
                assert _wait_for_close(ws, deadline)["reason"] == "login_ended"
                assert ws.recv() in ("", b"")
                assert not _is_open(url_a, terminal)

                assert _is_open(url_a, others)
                _run_shell_roundtrip(others_ws, time.time() + timeout)
            finally:
                ws.close()
                others_ws.close()

    def test_signing_in_as_another_user_through_another_node(
        self,
        processes: ProcessManager,
        nodes,
        wg_c_ed25519_pubkey,
        otp_key_base32,
        otp_key_base64,
        timeout,
    ):
        url_a, url_b = nodes
        with _user_and_target(processes, nodes, wg_c_ed25519_pubkey) as (user, target):
            with admin_client(url_a) as api:
                second = api.create_user(
                    sdk.CreateUserRequest(username=f"second-{uuid4()}")
                )
                api.create_password_credential(
                    second.id, sdk.NewPasswordCredential(password="123")
                )
                api.create_otp_credential(
                    second.id,
                    sdk.NewOtpCredential(secret_key=list(b64decode(otp_key_base64))),
                )
                api.update_user(
                    second.id,
                    sdk.UserDataRequest(
                        username=second.username,
                        credential_policy=sdk.UserRequireCredentialsPolicy(
                            http=["Password", "Totp"]
                        ),
                    ),
                )
            browser = _signed_in(url_a)
            assert _username(browser, url_b) == user.username
            terminal = _create_session(url_a, browser, target)
            ws = _stream(browser, url_b, terminal)
            try:
                deadline = time.time() + timeout
                _wait_for_phase(ws, "connected", deadline)

                # The password is given to node A, which holds the login; the
                # one-time password to node B, which passes it on to A.
                response = browser.post(
                    f"{url_a}/@warpgate/api/auth/login",
                    json={"username": second.username, "password": "123"},
                )
                assert response.status_code // 100 != 2
                response = browser.post(
                    f"{url_b}/@warpgate/api/auth/otp",
                    json={"otp": pyotp.TOTP(otp_key_base32).now()},
                )
                assert response.status_code // 100 == 2, response.text
                for url in nodes:
                    assert _username(browser, url) == second.username

                assert _wait_for_close(ws, deadline)["reason"] == "login_ended"
                assert not _is_open(url_a, terminal)
            finally:
                ws.close()
