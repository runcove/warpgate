import re
import subprocess

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .test_login_protection import _lp_wg
from .test_ssh_proto import setup_user_and_target


def _offer_is_accepted(processes: ProcessManager, wg, user, target, timeout) -> bool:
    client = processes.start_ssh_client(
        "-v",
        f"{user.username}:{target.name}@localhost",
        "-p",
        str(wg.ssh_port),
        "-o",
        "IdentityFile=ssh-keys/id_ed25519",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "BatchMode=yes",
        "true",
        stderr=subprocess.PIPE,
    )
    _, stderr = client.communicate(timeout=timeout)
    return b"Server accepts key" in stderr


def test_offer_reveals_nothing_outside_the_allowed_ip_ranges(
    processes: ProcessManager,
    timeout,
    wg_c_ed25519_pubkey,
    shared_wg: WarpgateProcess,
):
    user, target = setup_user_and_target(processes, shared_wg, wg_c_ed25519_pubkey)
    assert _offer_is_accepted(processes, shared_wg, user, target, timeout)

    with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
        api.update_user(
            user.id,
            sdk.UserDataRequest(
                username=user.username, allowed_ip_ranges=["9.9.9.9/32"]
            ),
        )
    assert not _offer_is_accepted(processes, shared_wg, user, target, timeout)


def _offer_transcript(processes: ProcessManager, wg, user, target, timeout, key):
    """Offer `key` (and nothing else) and return what the client saw of the
    server's answer: whether it accepted the key, and the lines that name the
    methods it would continue with."""
    client = processes.start_ssh_client(
        "-v",
        f"{user.username}:{target.name}@localhost",
        "-p",
        str(wg.ssh_port),
        "-o",
        f"IdentityFile={key}",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "BatchMode=yes",
        "true",
        stderr=subprocess.PIPE,
    )
    _, stderr = client.communicate(timeout=timeout)
    lines = stderr.decode(errors="replace").splitlines()
    accepted = any("Server accepts key" in line for line in lines)
    # What the server let the client see: the methods it would continue with,
    # the refusal, or how the connection ended before any of that (a blocked
    # IP is dropped when it connects, before a key is ever offered). Addresses
    # and ports are taken out, so only the server's behaviour is compared.
    markers = (
        "Authentications that can continue",
        "Permission denied",
        "Connection closed by",
        "Connection reset by",
        "kex_exchange_identification",
    )
    answer = [
        re.sub(r"\d+(\.\d+){3}|\[[0-9a-fA-F:]+\]|port \d+", "<addr>", line)
        for line in lines
        if any(marker in line for marker in markers)
    ]
    return accepted, answer


def _failed_password_login(processes: ProcessManager, wg, user, target, timeout):
    client = processes.start_ssh_client(
        f"{user.username}:{target.name}@localhost",
        "-p",
        str(wg.ssh_port),
        "-i",
        "/dev/null",
        "-o",
        "PreferredAuthentications=password",
        password="wrong",
    )
    client.communicate(timeout=timeout)
    assert client.returncode != 0


KNOWN_KEY = "ssh-keys/id_ed25519"  # the key setup_user_and_target registers
UNKNOWN_KEY = "ssh-keys/id_rsa"  # no user has it


def _assert_offers_refused_alike(processes, wg, user, target, timeout):
    known_accepted, known_answer = _offer_transcript(
        processes, wg, user, target, timeout, KNOWN_KEY
    )
    unknown_accepted, unknown_answer = _offer_transcript(
        processes, wg, user, target, timeout, UNKNOWN_KEY
    )
    assert not known_accepted, "the protected user's own key offer was accepted"
    assert not unknown_accepted
    assert known_answer, "no server answer captured, so nothing was compared"
    assert known_answer == unknown_answer, (
        "the refusal tells a known key from an unknown one: "
        f"{known_answer!r} vs {unknown_answer!r}"
    )


def test_offer_reveals_nothing_for_a_locked_out_user(
    processes: ProcessManager,
    timeout,
    wg_c_ed25519_pubkey,
):
    wg = _lp_wg(processes, ip_max=100, user_max=3)
    user, target = setup_user_and_target(processes, wg, wg_c_ed25519_pubkey)

    # Before the lockout the known key is accepted, so the refusals below are
    # the lockout's doing.
    assert _offer_is_accepted(processes, wg, user, target, timeout)

    for _ in range(3):
        _failed_password_login(processes, wg, user, target, timeout)

    _assert_offers_refused_alike(processes, wg, user, target, timeout)

    with admin_client(f"https://localhost:{wg.http_port}") as api:
        api.unlock_user(user.username)
    assert _offer_is_accepted(processes, wg, user, target, timeout)


def test_offer_reveals_nothing_for_a_blocked_ip(
    processes: ProcessManager,
    timeout,
    wg_c_ed25519_pubkey,
):
    """A blocked IP is dropped when it connects, before any key is offered, so
    this pins that a blocked client learns nothing either way. It does not
    exercise the gate on offers: test_offer_reveals_nothing_for_a_locked_out_user
    does that."""
    wg = _lp_wg(processes, ip_max=3, user_max=100)
    user, target = setup_user_and_target(processes, wg, wg_c_ed25519_pubkey)
    assert _offer_is_accepted(processes, wg, user, target, timeout)

    for _ in range(3):
        _failed_password_login(processes, wg, user, target, timeout)

    _assert_offers_refused_alike(processes, wg, user, target, timeout)

    with admin_client(f"https://localhost:{wg.http_port}") as api:
        blocked = api.list_blocked_ips()
        assert blocked, "expected the failed logins to block the IP"
        for entry in blocked:
            api.unblock_ip(sdk.UnblockIpRequest(ip=entry.ip_address))
    assert _offer_is_accepted(processes, wg, user, target, timeout)
