"""`step_up_interval.ssh` and the age of the browser sign-in that approves.

An approval counts for a stale key only when it comes from a browser session
with a recent single sign-on. One that doesn't count must never leave the SSH
client waiting for nothing.
"""

import fcntl
import os
import pty
import select
import subprocess
import termios
import time
from pathlib import Path
from uuid import uuid4

import pytest
import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .oidc_provider import OidcProvider
from .test_ssh_user_auth_in_browser import _setup_pubkey_user
from .util import wait_port

PROVIDER = "test-oidc"
# How long SSH waits for an approval. An outcome well inside it was not the
# wait running out.
WAIT = 60
MESSAGE = b"The approval came from a browser session without a recent single sign-on"


class Gateway:
    """A gateway with SSH step-up at 1h, a user with a never-stamped key, a
    password and an SSO credential, and a browser."""

    def __init__(self, processes, idp, trusted_key, auto_continue=True):
        self.processes = processes
        self.log_path = processes.ctx.tmpdir / f"wg-log-{uuid4()}.log"
        self.wg = processes.start_wg(
            config_patch={
                "external_host": "127.0.0.1",
                "sso_providers": [idp.config(PROVIDER)],
                "ssh": {
                    "web_auth_auto_continue": auto_continue,
                    "web_auth_wait_timeout": f"{WAIT}s",
                },
                "step_up_interval": {"ssh": "1h"},
            },
            stdout=open(self.log_path, "w"),
            stderr=subprocess.STDOUT,
        )
        wait_port(self.wg.http_port, for_process=self.wg.process, recv=False)
        wait_port(self.wg.ssh_port, for_process=self.wg.process)
        ssh_port = processes.start_ssh_server(trusted_keys=[trusted_key])
        wait_port(ssh_port)

        self.url = f"https://127.0.0.1:{self.wg.http_port}"
        self.api = f"{self.url}/@warpgate/api"
        self.browser = requests.Session()
        self.browser.verify = False
        self.keyboard, self.tty = pty.openpty()
        with admin_client(self.url) as api:
            self.user, self.target = _setup_pubkey_user(
                api, ssh_port, open("ssh-keys/id_ed25519.pub").read().strip(), False
            )
            api.create_sso_credential(
                self.user.id, sdk.NewSsoCredential(email=idp.email, provider=PROVIDER)
            )

    def sign_in_with_sso(self):
        start = self.browser.get(f"{self.api}/sso/providers/{PROVIDER}/start")
        assert start.status_code == 200, start.text
        self.follow_sso(start.json()["url"])

    def follow_sso(self, authorize_url) -> str:
        """Through the provider and back; returns where the browser ends up."""
        at_provider = requests.get(authorize_url, allow_redirects=False)
        back = self.browser.get(at_provider.headers["Location"], allow_redirects=False)
        assert back.status_code // 100 == 3, back.text
        assert "login_error" not in back.headers["Location"], back.headers["Location"]
        return back.headers["Location"]

    def sign_in_with_password(self):
        r = self.browser.post(
            f"{self.api}/auth/login",
            json={"username": self.user.username, "password": "123"},
        )
        assert r.status_code == 201, r.text

    def ssh(self):
        return self.processes.start_ssh_client(
            f"{self.user.username}:{self.target.name}@localhost",
            "-p",
            str(self.wg.ssh_port),
            "-o",
            "IdentityFile=ssh-keys/id_ed25519",
            "echo",
            "in",
            stderr=subprocess.PIPE,
            # A terminal of its own, where the client asks for "Enter": without
            # one it answers every prompt at once with nothing.
            start_new_session=True,
            preexec_fn=lambda: fcntl.ioctl(self.tty, termios.TIOCSCTTY, 0),
            pass_fds=(self.tty,),
        )

    def press_enter_when_asked(self):
        """Waits for the prompt on the client's terminal, then answers it."""
        shown = b""
        while b"Press Enter when done" not in shown:
            ready, _, _ = select.select([self.keyboard], [], [], 30)
            assert ready, shown
            shown += os.read(self.keyboard, 4096)
        os.write(self.keyboard, b"\n")

    def wait_for_request(self) -> str:
        """The pending SSH request's id, once the client waits on it."""
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            pending = self.browser.get(f"{self.api}/auth/web-auth-requests").json()
            waiting = "Keyboard-interactive auth as" in self.log_path.read_text()
            if waiting and pending:
                assert pending[0]["protocol"] == "SSH"
                return pending[0]["id"]
            time.sleep(0.1)
        raise AssertionError("the login never asked for an approval")

    def request(self, request_id):
        r = self.browser.get(f"{self.api}/auth/state/{request_id}")
        assert r.status_code == 200, r.text
        return r.json()

    def approve(self, request_id):
        return self.browser.post(
            f"{self.api}/auth/state/{request_id}/approve", json={"scope": "Once"}
        )


@pytest.fixture
def idp():
    # The user signed in at the provider two hours ago: too old for SSH.
    with OidcProvider("user@example.com", time.time() - 7200) as provider:
        yield provider


class TestStepUpFreshSignIn:
    def test_stale_sign_in_must_sign_in_again_before_approving(
        self, processes: ProcessManager, wg_c_ed25519_pubkey: Path, idp
    ):
        gw = Gateway(processes, idp, wg_c_ed25519_pubkey.read_text())
        gw.sign_in_with_sso()

        client = gw.ssh()
        request_id = gw.wait_for_request()

        # Refused, saying what to do, and nothing is recorded.
        refused = gw.approve(request_id)
        assert refused.status_code == 409, (refused.status_code, refused.text)
        assert refused.json() == {"sso_provider": PROVIDER}
        pending = gw.request(request_id)
        assert pending["state"] == "WebUserApprovalNeeded"
        assert pending["fresh_sign_in"] == {"sso_provider": PROVIDER}
        assert client.poll() is None, "the refused approval ended the login"

        # The page's own way out: a forced sign-in that comes back to the
        # same request.
        page = f"/@warpgate#/login/{request_id}"
        start = gw.browser.get(
            f"{gw.api}/sso/auto-start",
            params={"force": "1", "provider": PROVIDER, "next": page},
            allow_redirects=False,
        )
        assert start.status_code == 302, start.text
        assert "prompt=login" in start.headers["Location"]
        assert gw.follow_sso(start.headers["Location"]) == f"{gw.url}{page}"

        assert gw.request(request_id).get("fresh_sign_in") is None
        assert client.poll() is None
        assert gw.approve(request_id).status_code == 200
        out, err = client.communicate(timeout=30)
        assert (client.returncode, out) == (0, b"in\n"), err

        # The approval vouched for the key: the next login asks for none.
        again = gw.ssh()
        out, err = again.communicate(timeout=30)
        assert (again.returncode, out) == (0, b"in\n"), err
        assert b"in your browser" not in err

    @pytest.mark.parametrize("auto_continue", [True, False], ids=["auto", "manual"])
    def test_approval_without_sso_ends_the_login_with_a_reason(
        self, processes: ProcessManager, wg_c_ed25519_pubkey: Path, idp, auto_continue
    ):
        """A password session may approve, but that never vouches for the key:
        SSH says so and stops, instead of waiting until its time runs out."""
        gw = Gateway(processes, idp, wg_c_ed25519_pubkey.read_text(), auto_continue)
        gw.sign_in_with_password()

        started = time.monotonic()
        client = gw.ssh()
        request_id = gw.wait_for_request()
        assert gw.request(request_id).get("fresh_sign_in") is None
        assert gw.approve(request_id).status_code == 200
        if not auto_continue:
            gw.press_enter_when_asked()

        out, err = client.communicate(timeout=WAIT + 30)
        assert client.returncode != 0
        assert out == b""
        assert err.count(MESSAGE) == 1, err
        assert time.monotonic() - started < WAIT / 2
