import subprocess
import time
from pathlib import Path
from uuid import uuid4

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .test_http_user_auth_oidc import _do_oidc_login, _make_sso_provider_config
from .test_ssh_user_auth_in_browser import _setup_pubkey_user
from .util import alloc_port, wait_port

# Long enough for an SSO login and an approval, far shorter than the command.
WINDOW_SECONDS = 20
CLOSED_LOG = "step-up window has passed"


def _start(processes: ProcessManager, step_up_interval, log_path: Path):
    """Returns (wg, url, oidc_port). An approval only meets the step-up when the
    approving browser session holds a fresh SSO stamp, so the OIDC mock is wired
    in when step-up is on; its redirect URI names 127.0.0.1."""
    config_patch = {
        "ssh": {
            "web_auth_auto_continue": True,
            "web_auth_wait_timeout": "25s",
        },
    }
    http_port = None
    oidc_port = None
    if step_up_interval:
        http_port = alloc_port()
        oidc_port = processes.start_oidc_server(http_port)
        config_patch["step_up_interval"] = {"ssh": step_up_interval}
        config_patch["sso_providers"] = [_make_sso_provider_config(oidc_port)]
        config_patch["external_host"] = "127.0.0.1"
    log_file = open(log_path, "w")
    wg = processes.start_wg(
        http_port=http_port,
        config_patch=config_patch,
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.ssh_port, for_process=wg.process)
    host = "127.0.0.1" if oidc_port else "localhost"
    return wg, f"https://{host}:{wg.http_port}", oidc_port


def _client(processes, wg, user, ssh_target, *command):
    return processes.start_ssh_client(
        f"{user.username}:{ssh_target.name}@localhost",
        "-p",
        str(wg.ssh_port),
        "-o",
        "IdentityFile=ssh-keys/id_ed25519",
        *command,
        stderr=subprocess.PIPE,
    )


def _approve_pending_ssh_request(session, url):
    for _ in range(100):
        pending = session.get(f"{url}/@warpgate/api/auth/web-auth-requests").json()
        ssh_pending = [p for p in pending if p["protocol"] == "SSH"]
        if ssh_pending:
            break
        time.sleep(0.1)
    else:
        raise AssertionError("the login never asked for SSO")
    r = session.post(
        f"{url}/@warpgate/api/auth/state/{ssh_pending[0]['id']}/approve",
        json={"scope": "Once"},
    )
    assert r.status_code == 200


class TestStepUpConnectionExpiry:
    def test_open_connection_closes_when_the_step_up_window_passes(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
    ):
        log_path = processes.ctx.tmpdir / f"wg-log-{uuid4()}.log"
        wg, url, oidc_port = _start(processes, f"{WINDOW_SECONDS}s", log_path)

        ssh_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(ssh_port)

        pubkey_text = open("ssh-keys/id_ed25519.pub").read().strip()
        with admin_client(url) as api:
            user, ssh_target = _setup_pubkey_user(api, ssh_port, pubkey_text, False)
            api.create_sso_credential(
                user.id,
                sdk.NewSsoCredential(
                    email="sam.tailor@gmail.com",
                    provider="test-oidc",
                ),
            )

        # The window runs from this SSO sign-in, not from the approval below.
        signing_in = time.monotonic()
        session, callback = _do_oidc_login(url, oidc_port)
        assert callback.status_code < 400, callback.text[:300]

        # The key has never done SSO, so the login asks for it; approving
        # stamps `last_sso_at` and opens a connection whose command runs far
        # longer than the window.
        ssh_client = _client(processes, wg, user, ssh_target, "sleep", "120")
        _approve_pending_ssh_request(session, url)

        try:
            ssh_client.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            ssh_client.kill()
            raise AssertionError(
                "the connection stayed open past its step-up window"
            )
        elapsed = time.monotonic() - signing_in

        assert ssh_client.returncode != 0
        assert CLOSED_LOG in log_path.read_text()
        # `auth_time` is in whole seconds, so the stamp can be up to one
        # second before the sign-in. Any sooner is a regression.
        assert elapsed >= WINDOW_SECONDS - 1, (
            f"closed after {elapsed:.1f}s, inside the window"
        )
        assert elapsed < 60

    def test_connection_stays_open_without_step_up(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey: Path,
    ):
        log_path = processes.ctx.tmpdir / f"wg-log-{uuid4()}.log"
        wg, url, _ = _start(processes, None, log_path)

        ssh_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(ssh_port)

        pubkey_text = open("ssh-keys/id_ed25519.pub").read().strip()
        with admin_client(url) as api:
            user, ssh_target = _setup_pubkey_user(api, ssh_port, pubkey_text, False)

        started = time.monotonic()
        ssh_client = _client(processes, wg, user, ssh_target, "sleep", "15")
        ssh_client.communicate(timeout=60)
        elapsed = time.monotonic() - started

        assert ssh_client.returncode == 0
        assert elapsed >= 15
        assert CLOSED_LOG not in log_path.read_text()
