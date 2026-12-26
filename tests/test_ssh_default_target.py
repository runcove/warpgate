import subprocess

import pytest

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .test_ssh_proto import setup_user_and_target
from .util import wait_port

DEFAULT_TARGET = "default-shell"


@pytest.fixture(scope="module")
def default_target_wg(processes: ProcessManager):
    wg = processes.start_wg(config_patch={"ssh": {"default_target": DEFAULT_TARGET}})
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.ssh_port, for_process=wg.process)
    return wg


@pytest.fixture(scope="module")
def default_and_other(processes: ProcessManager, default_target_wg, wg_c_ed25519_pubkey):
    """A user with access to the default target, and one with access to another."""
    member, default = setup_user_and_target(
        processes, default_target_wg, wg_c_ed25519_pubkey, "SetEnv REACHED=default"
    )
    with admin_client(f"https://localhost:{default_target_wg.http_port}") as api:
        api.update_target(
            default.id,
            sdk.TargetDataRequest(
                name=DEFAULT_TARGET,
                require_approval=False,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=default.options,
            ),
        )
    outsider, other = setup_user_and_target(
        processes, default_target_wg, wg_c_ed25519_pubkey, "SetEnv REACHED=other"
    )
    return member, outsider, other


def sign_in(processes, wg: WarpgateProcess, login: str, timeout):
    client = processes.start_ssh_client(
        f"{login}@localhost",
        "-p",
        str(wg.ssh_port),
        "-i",
        "/dev/null",
        "-o",
        "PreferredAuthentications=password",
        "echo reached=$REACHED",
        stderr=subprocess.PIPE,
        password="123",
    )
    stdout, stderr = client.communicate(timeout=timeout)
    return client.returncode, stdout, stderr


class Test:
    def test_no_named_target_leads_to_the_default(
        self, processes: ProcessManager, timeout, default_target_wg, default_and_other
    ):
        member, _, _ = default_and_other
        code, stdout, stderr = sign_in(
            processes, default_target_wg, member.username, timeout
        )
        assert (code, stdout) == (0, b"reached=default\n"), stderr

    def test_the_default_needs_access_like_any_target(
        self, processes: ProcessManager, timeout, default_target_wg, default_and_other
    ):
        _, outsider, _ = default_and_other
        code, stdout, stderr = sign_in(
            processes, default_target_wg, outsider.username, timeout
        )
        assert (code, stdout) == (255, b""), stderr
        assert b"Permission denied" in stderr

    def test_a_named_target_wins_over_the_default(
        self, processes: ProcessManager, timeout, default_target_wg, default_and_other
    ):
        _, outsider, other = default_and_other
        code, stdout, stderr = sign_in(
            processes,
            default_target_wg,
            f"{outsider.username}:{other.name}",
            timeout,
        )
        assert (code, stdout) == (0, b"reached=other\n"), stderr
