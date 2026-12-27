from uuid import uuid4
import hashlib
import http.server
import json
import logging
import os
import paramiko
import requests
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import warnings
import pytest
from textwrap import dedent

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .util import read_until, wait_port, alloc_port, target_host


@pytest.fixture
def stall_wg(processes: ProcessManager):
    """A Warpgate whose config still sets the deprecated `channel_stall_timeout`
    (2 s): the config must load, and the setting must have no effect, so no
    channel is closed for a target that does not read."""
    wg = processes.start_wg(config_patch={"ssh": {"channel_stall_timeout": "2s"}})
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.ssh_port, for_process=wg.process)
    yield wg


@pytest.fixture
def slow_stall_wg(processes: ProcessManager):
    """Like `stall_wg`, with the deprecated setting at 5 s."""
    wg = processes.start_wg(config_patch={"ssh": {"channel_stall_timeout": "5s"}})
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.ssh_port, for_process=wg.process)
    yield wg


common_args = [
    "-i",
    "/dev/null",
    "-o",
    "PreferredAuthentications=password",
]


def echo_through(processes, wg, user, target, timeout, *ssh_args):
    """Runs `echo` on the target through Warpgate and reports whether its
    output came back"""
    client = processes.start_ssh_client(
        f"{user.username}:{target.name}@localhost",
        "-p",
        str(wg.ssh_port),
        *common_args,
        *ssh_args,
        "echo", "123",
        password="123",
    )
    stdout, _ = client.communicate(timeout=timeout)
    return stdout == b"123\n"


def setup_user_and_target(
    processes: ProcessManager,
    wg: WarpgateProcess,
    warpgate_client_key,
    extra_config='',
    *,
    ssh_port=None,
    host=None,
    username="root",
    auth=None,
    jump_host=None,
):
    if ssh_port is None:
        ssh_port = processes.start_ssh_server(
            trusted_keys=[warpgate_client_key.read_text()],
            extra_config=extra_config,
        )
        wait_port(ssh_port)
    if host is None:
        # localhost, or the pre-started sshd's host in CI (util.target_host)
        host = target_host(ssh_port)

    url = f"https://localhost:{wg.http_port}"
    with admin_client(url) as api:
        role = api.create_role(
            sdk.RoleDataRequest(name=f"role-{uuid4()}"),
        )
        user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
        api.create_password_credential(
            user.id, sdk.NewPasswordCredential(password="123")
        )
        api.create_public_key_credential(
            user.id,
            sdk.NewPublicKeyCredential(
                label="Public Key",
                openssh_public_key=open("ssh-keys/id_ed25519.pub").read().strip(),
            ),
        )
        api.add_user_role(user.id, role.id)
        ssh_target = api.create_target(
            sdk.TargetDataRequest(
                name=f"ssh-{uuid4()}",
                require_approval=False,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=sdk.TargetOptions(
                    sdk.TargetOptionsTargetSSHOptions(
                        kind="Ssh",
                        allow_insecure_algos=False,
                        host=host,
                        port=ssh_port,
                        username=username,
                        auth=auth
                        or sdk.SSHTargetAuth(
                            sdk.SSHTargetAuthSshTargetPublicKeyAuth(kind="PublicKey")
                        ),
                        jump_host=jump_host,
                    )
                ),
            )
        )
        api.add_target_role(ssh_target.id, role.id)
        return user, ssh_target


class UnansweringForwardTarget(paramiko.ServerInterface):
    """SSH target that accepts a shell and never answers a forwarding
    request. It holds the request until the peer drops the connection"""

    def __init__(self):
        self.shell_requested = threading.Event()
        self.forward_requested = threading.Event()
        self.abandoned = threading.Event()
        self.connection = None
        self.transport = None
        self.listener = socket.create_server(("127.0.0.1", 0))
        # The accepting thread exits if nothing connects
        self.listener.settimeout(60)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        try:
            self.connection, _ = self.listener.accept()
        except OSError:
            return
        self.transport = paramiko.Transport(self.connection)
        self.transport.add_server_key(
            paramiko.Ed25519Key.from_private_key_file("ssh-keys/id_ed25519")
        )
        self.transport.start_server(server=self)

    def close(self):
        self.listener.close()
        if self.connection:
            # Closing alone does not wake a thread blocked in recv()
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        if self.transport:
            self.transport.close()

    def _hold_until_abandoned(self):
        self.forward_requested.set()
        # paramiko runs this callback on its reader thread, so nothing else
        # reads the connection. paramiko sets a short timeout on the socket,
        # so recv() is retried
        while True:
            try:
                if not self.connection.recv(4096):
                    break
            except socket.timeout:
                continue
            except OSError:
                break
        self.abandoned.set()

    def get_allowed_auths(self, username):
        return "publickey"

    def check_auth_publickey(self, username, key):
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_shell_request(self, channel):
        self.shell_requested.set()
        return True

    def check_channel_direct_tcpip_request(self, chanid, origin, destination):
        self._hold_until_abandoned()
        return paramiko.OPEN_FAILED_CONNECT_FAILED

    def check_port_forward_request(self, address, port):
        self._hold_until_abandoned()
        return False


def input_chunks(seed: bytes, total: int, chunk_size: int = 65536):
    """`total` bytes (a multiple of `chunk_size`) in chunks that all differ and
    differ between seeds, so a dropped, repeated, reordered or misdirected chunk
    changes the SHA-256 of the whole stream."""
    for index in range(total // chunk_size):
        block = hashlib.sha256(seed + index.to_bytes(8, "big")).digest()
        yield block * (chunk_size // len(block))


def input_digest(seed: bytes, total: int) -> str:
    digest = hashlib.sha256()
    for chunk in input_chunks(seed, total):
        digest.update(chunk)
    return digest.hexdigest()


def run_on_target(transport: paramiko.Transport, command: str, timeout: float):
    channel = transport.open_session(timeout=timeout)
    channel.settimeout(timeout)
    channel.exec_command(command)
    return channel


def read_to_eof(channel: paramiko.Channel) -> bytes:
    """Everything the channel sends until it ends; the channel's timeout is the
    deadline."""
    data = b""
    while True:
        chunk = channel.recv(65536)
        if not chunk:
            return data
        data += chunk


def exit_status_within(channel: paramiko.Channel, seconds: float) -> int:
    """The channel's exit status, or a failure after `seconds`. Unlike
    `recv_exit_status()`, which waits without limit, a channel that never reports
    an exit fails fast here with a clear message."""
    deadline = time.monotonic() + seconds
    while not channel.exit_status_ready():
        assert time.monotonic() < deadline, f"no exit status within {seconds} s"
        time.sleep(0.1)
    return channel.recv_exit_status()


# The client socket's send buffer. Linux doubles the value, so the kernel holds
# 128 KiB. Left to autotuning it would hold up to about 4 MiB of what the client
# "sent", which would be a flaky term in the test's bound.
CLIENT_SNDBUF = 64 * 1024


def connect_with_small_sndbuf(port: int) -> socket.socket:
    """A TCP connection to localhost:port whose send buffer is pinned before
    connect, for paramiko.Transport(sock)."""
    last = None
    for family, kind, proto, _, addr in socket.getaddrinfo(
        "localhost", port, type=socket.SOCK_STREAM
    ):
        sock = socket.socket(family, kind, proto)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, CLIENT_SNDBUF)
            sock.connect(addr)
            return sock
        except OSError as e:
            sock.close()
            last = e
    raise last


def start_delay_proxy(upstream, delay: float):
    """A TCP proxy to `upstream` (host, port) that accepts a connection, waits
    `delay` seconds and only then connects upstream and relays. A target behind
    it takes `delay` seconds to complete its SSH handshake. Returns the port
    and a function that stops it."""
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)

    def pipe(source, destination):
        try:
            while True:
                data = source.recv(65536)
                if not data:
                    break
                destination.sendall(data)
        except OSError:
            pass
        finally:
            try:
                destination.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def serve(client):
        time.sleep(delay)
        try:
            remote = socket.create_connection(upstream, timeout=10)
        except OSError:
            client.close()
            return
        remote.settimeout(None)
        threading.Thread(target=pipe, args=(client, remote), daemon=True).start()
        pipe(remote, client)
        client.close()
        remote.close()

    def accept_loop():
        while True:
            try:
                client, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(client,), daemon=True).start()

    threading.Thread(target=accept_loop, daemon=True).start()
    return listener.getsockname()[1], listener.close


def wait_until_held(counters, deadline: float, quiet: float = 3.0, at_least: int = 1):
    """Wait until the senders have sent at least `at_least` bytes in all and
    then made no progress for `quiet` seconds, that is until every one of them
    is blocked. This is the one fixed wait: a blocked write cannot be observed
    from outside, only the absence of progress. `at_least` keeps a pause
    before the input really starts flowing (the target still connecting) from
    passing for a hold. Returns the total sent."""
    last = -1
    unchanged_since = time.monotonic()
    while time.monotonic() < deadline:
        total = sum(counters)
        if total != last:
            last = total
            unchanged_since = time.monotonic()
        elif total >= at_least and time.monotonic() - unchanged_since >= quiet:
            return total
        time.sleep(0.25)
    raise AssertionError(f"the senders did not settle; {last} bytes sent so far")


class Test:
    def test_stdout_stderr(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            "sh",
            "-c",
            '"echo -n stdout; echo -n stderr >&2"',
            password="123",
            stderr=subprocess.PIPE,
        )

        stdout, stderr = ssh_client.communicate(timeout=timeout)
        assert b"stdout" == stdout
        assert stderr.endswith(b"stderr")

    def test_pty(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-tt",
            *common_args,
            "echo",
            "hello",
            password="123",
        )

        output = ssh_client.communicate(timeout=timeout)[0]
        assert ssh_target.name.encode() in output
        assert b"hello\r\n" in output

    # https://github.com/warp-tech/warpgate/issues/1375
    def test_pipelined_channel_requests_get_one_reply_each(
        self, processes: ProcessManager, timeout, wg_c_ed25519_pubkey, shared_wg
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        # ssh sends x11-req, pty-req and exec back to back and matches the
        # replies by position. Without xauth, -Y sends made-up X11 auth data,
        # so no X server is needed.
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-vv",
            "-tt",
            "-Y",
            "-o",
            "XAuthLocation=/nonexistent",
            *common_args,
            "echo",
            "hello",
            password="123",
            stderr=subprocess.PIPE,
            env={**os.environ, "DISPLAY": "localhost:99"},
        )

        stdout, stderr = ssh_client.communicate(timeout=timeout)
        assert b"hello\r\n" in stdout
        for request in [b"X11 forwarding", b"PTY allocation", b"exec"]:
            assert stderr.count(request + b" request accepted") == 1, stderr

    def test_refused_subsystem_closes_the_channel(
        self, processes: ProcessManager, timeout, wg_c_ed25519_pubkey, shared_wg
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            "-s",
            "no-such-subsystem",
            password="123",
        )

        ssh_client.communicate(timeout=timeout)
        assert ssh_client.returncode != 0

    # https://github.com/warp-tech/warpgate/issues/2777
    def test_window_change_while_connecting_reaches_the_target(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        # Some clients (e.g. Tabby) request the PTY at a default size and send
        # their real size right after the shell request, while Warpgate is
        # still connecting to the target. That resize must not be lost.
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )

        transport = paramiko.Transport(("localhost", shared_wg.ssh_port))
        try:
            transport.connect(
                username=f"{user.username}:{ssh_target.name}", password="123"
            )
            channel = transport.open_session()
            channel.settimeout(timeout)
            channel.get_pty(width=80, height=24)
            channel.invoke_shell()
            channel.resize_pty(width=235, height=54)
            channel.sendall(b"stty size; exit\n")

            output = b""
            while b"54 235" not in output:
                try:
                    chunk = channel.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                output += chunk
            assert b"54 235" in output, output
        finally:
            transport.close()

    def test_unknown_host_key_prompts_before_the_target_is_reached(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        # The trust prompt is shown on the client's own PTY channel, and the
        # host key is checked while the target connection is being dialed — so
        # the channel has to be open and carrying a PTY by then, before
        # anything of the target's exists. A session that only confirms its
        # channels once the target is up has nowhere to ask, and #1286 is back:
        # the connection is dropped instead of prompting.
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            api.update_parameters(
                sdk.ParameterUpdate(
                    ssh_host_key_verification=sdk.SshHostKeyVerificationMode.PROMPT
                )
            )
        try:
            ssh_client = processes.start_ssh_client(
                # -tt: force a pty even though our stdin is a pipe, otherwise
                # there is no channel to prompt on.
                "-tt",
                f"{user.username}:{ssh_target.name}@localhost",
                "-p",
                str(shared_wg.ssh_port),
                "-o",
                "IdentityFile=ssh-keys/id_ed25519",
                "-o",
                "PreferredAuthentications=publickey",
                stderr=subprocess.STDOUT,
            )

            prompt = read_until(
                ssh_client.stdout, b"Trust this key?", time.monotonic() + timeout
            )
            assert b"Trust this key?" in prompt, prompt

            # The answer is matched as a single-byte console input, so nothing
            # else may ride along in the same packet.
            ssh_client.stdin.write(b"y")
            ssh_client.stdin.flush()
            time.sleep(1)

            # Typed before the target is necessarily up: early stdin is
            # buffered by the remote client and replayed into the shell.
            ssh_client.stdin.write(b"echo host-key-marker\nexit\n")
            ssh_client.stdin.flush()
            assert b"host-key-marker" in ssh_client.communicate(timeout=timeout)[0]
        finally:
            with admin_client(url) as api:
                api.update_parameters(
                    sdk.ParameterUpdate(
                        ssh_host_key_verification=sdk.SshHostKeyVerificationMode.AUTOACCEPT
                    )
                )

    def test_signals(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        timeout,
        shared_wg: WarpgateProcess,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-v",
            *common_args,
            "sh",
            "-c",
            '"pkill -9 sh"',
            password="123",
        )

        ssh_client.communicate(timeout=timeout)
        assert ssh_client.returncode != 0

    # A ControlMaster closes a mux session on EOF without waiting for
    # exit-status (#2872); the plain client is the control.
    @pytest.mark.parametrize("multiplexed", [False, True])
    def test_exit_status_after_output_closes(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        multiplexed,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        destination = [
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
        ]
        command = "exec >&- 2>&-; sleep 1; exit 3"
        with tempfile.TemporaryDirectory() as tmp:
            if multiplexed:
                control_path = os.path.join(tmp, "mux")
                processes.start_ssh_client(
                    *destination,
                    "-o",
                    "ControlMaster=yes",
                    "-o",
                    f"ControlPath={control_path}",
                    "-N",
                    password="123",
                )
                for _ in range(timeout * 10):
                    if os.path.exists(control_path):
                        break
                    time.sleep(0.1)
                else:
                    raise AssertionError("the master never opened its control socket")
                ssh_client = processes.start_ssh_client(
                    *destination,
                    "-o",
                    "ControlMaster=no",
                    "-o",
                    f"ControlPath={control_path}",
                    command,
                    stderr=subprocess.PIPE,
                )
            else:
                ssh_client = processes.start_ssh_client(
                    *destination,
                    command,
                    password="123",
                    stderr=subprocess.PIPE,
                )

            stderr = ssh_client.communicate(timeout=timeout)[1]

        assert ssh_client.returncode == 3, stderr

    def test_direct_tcpip(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        # The destination is served by this test rather than a public site: a
        # public HTTPS site answered with a redirect, which requests followed
        # over a direct connection, so the asserted response never crossed
        # the tunnel. The body spans several SSH packets and carries a per-run
        # nonce, so only a complete forward reproduces it. Plain HTTP is
        # enough — the byte stream is under test, not TLS.
        nonce = uuid4().hex
        body = nonce.encode() * 4096
        served = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                served.append(self.path)
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        # All interfaces: the target container reaches the runner through the
        # Docker host gateway, not through loopback.
        server = http.server.ThreadingHTTPServer(("0.0.0.0", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()

        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        local_port = alloc_port()
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-v",
            *common_args,
            "-L",
            f"{local_port}:host.docker.internal:{server.server_address[1]}",
            "-N",
            password="123",
        )
        try:
            wait_port(local_port, recv=False)

            s = requests.Session()
            retries = requests.adapters.Retry(total=5, backoff_factor=1)
            s.mount("http://", requests.adapters.HTTPAdapter(max_retries=retries))
            response = s.get(
                f"http://localhost:{local_port}/{nonce}",
                timeout=timeout,
                allow_redirects=False,
            )
            assert response.status_code == 200
            assert response.content == body
            assert f"/{nonce}" in served
        finally:
            ssh_client.kill()
            server.shutdown()
            server.server_close()

    # https://github.com/warp-tech/warpgate/issues/2680
    def test_direct_tcpip_recording_ends_with_its_last_channel(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        # Each forwarded host:port is recorded through a recorder that holds an
        # open file. Channels open at the same time share it, but once the last
        # of them closes it must be released: kept for the whole SSH session, a
        # client that keeps forwarding to new ports (VS Code) runs the process
        # out of file descriptors.
        class Echo(socketserver.BaseRequestHandler):
            def handle(self):
                while data := self.request.recv(4096):
                    self.request.sendall(data)

        servers = []
        for _ in range(3):
            # All interfaces: the target container reaches the runner through
            # the Docker host gateway, not through loopback.
            server = socketserver.ThreadingTCPServer(("0.0.0.0", 0), Echo)
            server.daemon_threads = True
            threading.Thread(target=server.serve_forever, daemon=True).start()
            servers.append(server)
        shared_port, *other_ports = [s.server_address[1] for s in servers]

        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )

        def open_forward(port):
            channel = transport.open_channel(
                "direct-tcpip",
                ("host.docker.internal", port),
                ("127.0.0.1", 0),
                timeout=timeout,
            )
            channel.settimeout(timeout)
            channel.sendall(b"ping")
            echoed = b""
            while len(echoed) < 4:
                chunk = channel.recv(4 - len(echoed))
                assert chunk, f"forward to {port} closed before echoing"
                echoed += chunk
            assert echoed == b"ping"
            return channel

        def recordings_by_port(api):
            [session] = api.get_sessions(username=user.username).items
            by_port = {}
            for recording in api.get_session_recordings(session.id):
                if recording.kind != sdk.RecordingKind.TRAFFIC:
                    continue
                port = json.loads(recording.metadata)["port"]
                by_port.setdefault(port, []).append(recording)
            return by_port

        def wait_for_recordings(api, condition, what):
            deadline = time.monotonic() + timeout
            while True:
                by_port = recordings_by_port(api)
                if condition(by_port):
                    return by_port
                if time.monotonic() > deadline:
                    raise AssertionError(f"{what}: {by_port}")
                time.sleep(0.5)

        def ended(by_port, port):
            return [r.ended is not None for r in by_port.get(port, [])] == [True]

        transport = paramiko.Transport(("localhost", shared_wg.ssh_port))
        try:
            transport.connect(
                username=f"{user.username}:{ssh_target.name}", password="123"
            )
            first = open_forward(shared_port)
            second = open_forward(shared_port)
            for port in other_ports:
                open_forward(port).close()
            first.close()

            with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
                by_port = wait_for_recordings(
                    api,
                    lambda by_port: all(ended(by_port, p) for p in other_ports),
                    "recordings of closed forwards did not end",
                )
                [shared] = by_port[shared_port]
                assert shared.ended is None, "recording ended while a channel still uses it"

                second.close()
                wait_for_recordings(
                    api,
                    lambda by_port: ended(by_port, shared_port),
                    "recording did not end with its last channel",
                )
        finally:
            transport.close()
            for server in servers:
                server.shutdown()
                server.server_close()

    # https://github.com/warp-tech/warpgate/issues/2328
    def test_direct_tcpip_server_speaks_first(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        # The first direct-tcpip channel to a given host:port must deliver bytes
        # the target sends on its own, before the client writes anything (#2328).
        # The target's own sshd (localhost:22 inside the container) greets with an
        # SSH-2.0 banner immediately, so it is a convenient server-first peer.
        #
        # On the buggy code the channel-open confirmation races the target's first
        # bytes and can lose, so the client never sees the banner. The race is
        # timing-sensitive: a single connection is flaky, but the first channel to
        # a host:port in a *fresh* session reliably loses often enough that a
        # handful of fresh sessions makes the regression deterministic. Recording
        # is left at its default (on) — that is the exact scenario reported.
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )

        checked = 0
        spawns = 0
        while checked < 8:
            # An ssh client that dies before the listener is up never opened a
            # channel, so it can't count as a pass — respawn it, within a
            # budget that still fails on systemic death.
            spawns += 1
            assert spawns <= 12, "too many ssh client startup failures"

            local_port = alloc_port()
            ssh_client = processes.start_ssh_client(
                f"{user.username}:{ssh_target.name}@localhost",
                "-p",
                str(shared_wg.ssh_port),
                *common_args,
                "-L",
                f"{local_port}:localhost:22",
                "-N",
                password="123",
            )
            try:
                # Do not probe the port first: every accepted connection opens a
                # fresh channel. A refused connection (listener not up yet) opens
                # nothing, so retrying the connect is safe — the first one that
                # succeeds is channel #1.
                deadline = time.time() + timeout
                conn = None
                while time.time() < deadline and ssh_client.poll() is None:
                    try:
                        conn = socket.create_connection(
                            ("localhost", local_port), timeout=5
                        )
                        break
                    except socket.error:
                        time.sleep(0.1)
                if conn is None:
                    assert ssh_client.poll() is not None, (
                        f"check {checked}: forwarded port never came up"
                    )
                    continue

                conn.settimeout(8)
                try:
                    banner = conn.recv(100)
                except socket.timeout:
                    banner = b""
                finally:
                    conn.close()

                assert banner.startswith(b"SSH-2.0"), (
                    f"check {checked}: first-channel banner never arrived "
                    f"(got {banner!r}) — server-first bytes were dropped"
                )
                checked += 1
            finally:
                ssh_client.kill()

    # https://github.com/warp-tech/warpgate/issues/2658
    def test_direct_tcpip_payload_starting_with_ctrl_c(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        # A terminal sends Ctrl-C as 0x03, and a session that is still
        # connecting to its target is aborted when one arrives. Forwarded data
        # is not keystrokes: RDP opens with a 0x03 TPKT header, and under `-N`
        # the first forwarded connection is what starts the target connection,
        # so its first bytes land mid-connect and must not end the session.
        payload = b"\x03\x00\x00\x13" + uuid4().hex.encode()

        class Echo(socketserver.BaseRequestHandler):
            def handle(self):
                while data := self.request.recv(4096):
                    self.request.sendall(data)

        # All interfaces: the target container reaches the runner through the
        # Docker host gateway, not through loopback.
        server = socketserver.ThreadingTCPServer(("0.0.0.0", 0), Echo)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()

        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        local_port = alloc_port()
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            "-L",
            f"{local_port}:host.docker.internal:{server.server_address[1]}",
            "-N",
            password="123",
        )
        try:
            # Do not probe the port first: the payload has to ride the
            # session's first forwarded connection, the one that starts the
            # target connection. A refused connection (listener not up yet)
            # opens no channel, so retrying the connect is safe.
            deadline = time.time() + timeout
            conn = None
            while time.time() < deadline and ssh_client.poll() is None:
                try:
                    conn = socket.create_connection(
                        ("localhost", local_port), timeout=5
                    )
                    break
                except socket.error:
                    time.sleep(0.1)
            assert conn is not None, "forwarded port never came up"

            with conn:
                conn.settimeout(timeout)
                conn.sendall(payload)
                echoed = b""
                while len(echoed) < len(payload):
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    echoed += chunk

            assert echoed == payload, "forwarded data did not make the round trip"
            assert ssh_client.poll() is None, "the session was aborted"
        finally:
            ssh_client.kill()
            server.shutdown()
            server.server_close()

    # https://github.com/warp-tech/warpgate/issues/2494
    def test_output_survives_a_stalled_client_window(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        # A client that stops draining a channel shuts its receive window, so
        # Warpgate's writes towards it queue up. If the session event loop parks
        # on one of those writes it can no longer answer the russh handler — and
        # the russh reader, blocked inside that handler, is the only thing that
        # can process the window update that would release the write. What parks
        # the reader is client->server traffic while the window is shut, so the
        # test sends some before draining.
        #
        # paramiko only replenishes the window from recv(), which gives the
        # precise control over draining that OpenSSH does not.
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )

        transport = paramiko.Transport(("localhost", shared_wg.ssh_port))
        try:
            transport.connect(
                username=f"{user.username}:{ssh_target.name}", password="123"
            )
            channel = transport.open_session()
            channel.settimeout(timeout)
            # More than everything in the path can hold: the client window, the
            # window Warpgate advertises to the target, and Warpgate's queues.
            channel.exec_command("head -c 67108864 /dev/zero")

            time.sleep(3)
            for _ in range(10):
                channel.sendall(b"x" * 4096)
                time.sleep(0.2)

            # Past the 2 MB paramiko had already buffered, so this can only be
            # satisfied by a session that is still moving data.
            wanted = 4 * 1024 * 1024
            received = 0
            while received < wanted:
                try:
                    chunk = channel.recv(65536)
                except socket.timeout:
                    raise AssertionError(
                        f"transfer stalled after {received} of {wanted} bytes"
                    )
                assert chunk, f"channel closed after {received} of {wanted} bytes"
                received += len(chunk)
        finally:
            transport.close()

    def test_a_channel_closed_with_output_pending_does_not_stall_the_next(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        # The client closes a channel whose output it stopped reading, so
        # Warpgate still holds data russh could not send. A new channel on the
        # same connection must still work (russh#789: the peer-closed channel
        # kept its pending data and gated every later write, so the next
        # channel's exec never got a reply; OpenSSH ControlMaster hung).
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        transport = paramiko.Transport(("localhost", shared_wg.ssh_port))
        try:
            transport.connect(
                username=f"{user.username}:{ssh_target.name}", password="123"
            )
            first = transport.open_session()
            first.exec_command("head -c 67108864 /dev/zero")
            # Never recv(): paramiko's 2 MiB window shuts and Warpgate's
            # writes towards the client pile up inside russh.
            time.sleep(3)
            first.close()  # CHANNEL_CLOSE from the client, output still pending

            result = {}

            def second_exec():
                try:
                    channel = transport.open_session(timeout=10)
                    channel.settimeout(10)
                    channel.exec_command("echo second")
                    result["out"] = channel.makefile("rb").read()
                except Exception as error:  # noqa: BLE001
                    result["error"] = error

            # paramiko's exec_command waits for the reply without a timeout.
            worker = threading.Thread(target=second_exec, daemon=True)
            worker.start()
            worker.join(30)
            assert not worker.is_alive(), (
                "the next channel on the connection never got a reply"
            )
            assert "error" not in result, result.get("error")
            assert result["out"] == b"second\n"
        finally:
            transport.close()

    def test_a_flooding_session_does_not_hold_up_others(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        # Session A floods output and then stops reading it; like every session
        # in this harness it is recorded. New sessions of the same user and
        # target, and new channels on a connection opened before the flood,
        # must keep answering promptly. Recording never waits for its disk
        # queue (it leaves data out and marks a gap instead), so a flood cannot
        # hold up its own session's loop, nor load the process into stalling
        # anyone else's.
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        username = f"{user.username}:{ssh_target.name}"

        def connect():
            transport = paramiko.Transport(("localhost", shared_wg.ssh_port))
            transport.connect(username=username, password="123")
            return transport

        def answers_within(seconds, run):
            result = {}

            def worker():
                try:
                    result["status"] = run()
                except Exception as error:  # noqa: BLE001
                    result["error"] = error

            thread = threading.Thread(target=worker, daemon=True)
            thread.start()
            thread.join(seconds)
            assert not thread.is_alive(), f"no answer within {seconds} s"
            assert "error" not in result, result.get("error")
            assert result["status"] == 0

        def exec_true(transport):
            channel = transport.open_session(timeout=10)
            channel.exec_command("true")
            return channel.recv_exit_status()

        long_lived = connect()
        flooding = connect()
        fresh = []
        try:
            flood = flooding.open_session()
            flood.settimeout(30)
            flood.exec_command("cat /dev/zero")
            received = 0
            while received < 10 * 1024 * 1024:
                chunk = flood.recv(65536)
                assert chunk, f"the flood ended after {received} bytes"
                received += len(chunk)
            # From here on A never reads again.

            def new_session():
                transport = connect()
                fresh.append(transport)
                return exec_true(transport)

            for _ in range(5):
                time.sleep(4)
                answers_within(5, lambda: exec_true(long_lived))
                answers_within(10, new_session)
        finally:
            for transport in [flooding, long_lived, *fresh]:
                transport.close()

    def test_input_waits_for_a_target_that_does_not_read(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        # The target runs a command that never reads its stdin, so once its
        # own window fills, every further byte the client sends can only wait
        # somewhere in Warpgate. Warpgate gives the channel's window back only
        # as the target takes input, so the client is held back to about what
        # the windows hold (a few MiB), not the whole upload.
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )

        transport = paramiko.Transport(("localhost", shared_wg.ssh_port))
        try:
            transport.connect(
                username=f"{user.username}:{ssh_target.name}", password="123"
            )
            channel = transport.open_session()
            channel.exec_command("sleep 60")
            channel.settimeout(0.5)

            chunk = b"x" * 32768
            sent = 0
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and sent < 256 * 1024 * 1024:
                try:
                    sent += channel.send(chunk)
                except socket.timeout:
                    pass

            assert sent < 32 * 1024 * 1024, (
                f"the client sent {sent} bytes to a target that reads none"
            )
        finally:
            transport.close()

    # https://github.com/warp-tech/warpgate/issues/2498
    def test_direct_tcpip_stuck_open_does_not_block_siblings(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        # A direct-tcpip destination that never answers leaves the target's
        # sshd blocked in connect() with no timeout, so warpgate never gets a
        # CHANNEL_OPEN reply. That open used to be awaited on the per-session
        # command loop, freezing every other channel of the session (#2498).
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )

        blackhole_port = alloc_port()
        good_port = alloc_port()
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            # TEST-NET-1: routable-looking, answered by nobody
            "-L",
            f"{blackhole_port}:192.0.2.1:80",
            "-L",
            f"{good_port}:localhost:22",
            "-N",
            password="123",
        )
        try:
            deadline = time.time() + timeout
            stuck = None
            while time.time() < deadline and ssh_client.poll() is None:
                try:
                    stuck = socket.create_connection(
                        ("localhost", blackhole_port), timeout=5
                    )
                    break
                except socket.error:
                    time.sleep(0.1)
            assert stuck is not None, "forwarded port never came up"

            # Confirm 192.0.2.1 really is a black hole here: if the network
            # answers with an RST or an ICMP unreachable, the open resolves and
            # there is nothing to be blocked by.
            stuck.settimeout(5)
            try:
                if stuck.recv(1) == b"":
                    pytest.skip("192.0.2.1 is not a black hole on this network")
            except socket.timeout:
                pass

            # The stuck open is now in flight. A sibling channel to a
            # known-good destination must still open and deliver bytes.
            sibling = socket.create_connection(("localhost", good_port), timeout=10)
            try:
                sibling.settimeout(10)
                banner = sibling.recv(100)
            finally:
                sibling.close()
            stuck.close()

            assert banner.startswith(b"SSH-2.0"), (
                f"sibling channel got {banner!r} — a stuck direct-tcpip open "
                f"is blocking the rest of the session"
            )
        finally:
            ssh_client.kill()

    @pytest.mark.parametrize("request_kind", ["direct-tcpip", "tcpip-forward"])
    def test_unanswered_forwarding_request_does_not_stall_the_session(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
        request_kind,
    ):
        # A target can take arbitrarily long to answer a direct-tcpip open or
        # a tcpip-forward. The session loop must still act on an admin close,
        # and the target client must still drop the target connection
        target = UnansweringForwardTarget()
        user, ssh_target = setup_user_and_target(
            processes,
            shared_wg,
            wg_c_ed25519_pubkey,
            ssh_port=target.port,
            host="127.0.0.1",
        )

        def request_forward():
            # Blocks until the connection closes
            try:
                if request_kind == "direct-tcpip":
                    transport.open_channel(
                        "direct-tcpip", ("192.0.2.1", 80), ("127.0.0.1", 1234)
                    )
                else:
                    transport.request_port_forward("127.0.0.1", 0)
            except (paramiko.SSHException, EOFError):
                pass

        transport = paramiko.Transport(("localhost", shared_wg.ssh_port))
        try:
            transport.connect(
                username=f"{user.username}:{ssh_target.name}", password="123"
            )
            channel = transport.open_session()
            channel.get_pty()
            # Warpgate connects to the target on the shell request
            channel.invoke_shell()
            assert target.shell_requested.wait(timeout), "target was never reached"

            threading.Thread(target=request_forward, daemon=True).start()
            assert target.forward_requested.wait(timeout), (
                "the forwarding request never reached the target"
            )

            with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
                (session,) = api.get_sessions(username=user.username).items
                api.close_session(session.id)

            transport.join(10)
            assert not transport.is_active(), (
                "the session did not act on the close while a forwarding "
                "request was waiting for the target"
            )
            assert target.abandoned.wait(10), (
                "the target connection outlived the session: its client is "
                "still waiting for the forwarding request to be answered"
            )
        finally:
            target.close()
            transport.close()

    def test_agent_forwarding_parallel(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        # Parallel access to the forwarded agent used to deadlock the
        # session event loop (#1459)
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )

        agent_dir = tempfile.mkdtemp()
        agent_sock = f"{agent_dir}/agent.sock"
        processes.start(["ssh-agent", "-D", "-a", agent_sock])
        for _ in range(100):
            if os.path.exists(agent_sock):
                break
            time.sleep(0.1)

        key_path = f"{agent_dir}/key"
        subprocess.check_call(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", key_path])
        env = {**os.environ, "SSH_AUTH_SOCK": agent_sock}
        subprocess.check_call(["ssh-add", key_path], env=env)

        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-v",
            *common_args,
            "-A",
            "ssh-add -L & ssh-add -L & ssh-add -L & wait",
            password="123",
            env=env,
        )
        output = ssh_client.communicate(timeout=timeout)[0]
        assert ssh_client.returncode == 0
        assert output.count(b"ssh-ed25519") == 3

    def test_tcpip_forward(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        fw_port = alloc_port()
        pf_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-v",
            *common_args,
            "-R",
            f"{fw_port}:www.google.com:443",
            "-N",
            password="123",
        )
        # time.sleep(5)
        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-v",
            *common_args,
            "curl",
            "-vk",
            "--http1.1",
            "-H", "Host: www.google.com",
            f"https://localhost:{fw_port}",
            password="123",
        )
        output = ssh_client.communicate(timeout=timeout)[0]
        assert ssh_client.returncode == 0
        assert b"</html>" in output
        pf_client.kill()

    def test_shell(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        script = dedent(
            f"""
            set timeout {timeout - 5}

            spawn ssh -tt {user.username}:{ssh_target.name}@localhost -p {shared_wg.ssh_port} -o StrictHostKeychecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password

            expect "password:"
            sleep 0.5
            send "123\\r"

            expect "#"
            sleep 0.5
            send "ls /bin/sh\\r"
            send "exit\\r"

            expect {{
                "/bin/sh"  {{ exit 0; }}
                eof {{ exit 1; }}
            }}

            exit 1
            """
        )

        ssh_client = processes.start(
            ["expect", "-d"], stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )

        output = ssh_client.communicate(script.encode(), timeout=timeout)[0]
        assert ssh_client.returncode == 0, output

    @pytest.mark.parametrize(
        "command", [["-tt"], ["-T"], ["-T", "echo", "hi"], ["-s", "sftp"]]
    )
    def test_connection_error(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        command,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        # Point the target at a port nothing listens on.
        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            options = ssh_target.options.actual_instance
            options.port = alloc_port()
            api.update_target(
                ssh_target.id,
                sdk.TargetDataRequest(
                    name=ssh_target.name,
                    require_approval=False,
                    ticket_requests_disabled=False,
                    ticket_require_approval=False,
                    options=sdk.TargetOptions(options),
                ),
            )

        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            "-i",
            "/dev/null",
            "-o",
            "PreferredAuthentications=password",
            *command,
            password="123",
            stderr=subprocess.PIPE,
        )

        out, err = (
            s.decode(errors="replace") for s in ssh_client.communicate(timeout=60)
        )
        if command == ["-tt"]:
            shown = out
        else:
            # A program reads the command's output, so the reason is not in it.
            shown = err
            assert out == "", repr(out[-400:])
        assert ssh_client.returncode != 0
        # The user is told what happened, not what the OS said.
        assert "Target connection failed: Target refused the connection" in shown, repr(
            shown[-400:]
        )
        assert "os error" not in shown, repr(shown[-400:])

    def test_sftp(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        with tempfile.TemporaryDirectory() as f:
            subprocess.check_call(
                [
                    "sftp",
                    "-P",
                    str(shared_wg.ssh_port),
                    "-o",
                    f"User={user.username}:{ssh_target.name}",
                    "-o",
                    "IdentitiesOnly=yes",
                    "-o",
                    "IdentityFile=ssh-keys/id_ed25519",
                    "-o",
                    "PreferredAuthentications=publickey",
                    "-o",
                    "StrictHostKeychecking=no",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                    "localhost:/etc/passwd",
                    f,
                ],
                stdout=subprocess.PIPE,
            )

            assert "root:x:0:0:root" in open(f + "/passwd").read()

    def test_insecure_protos(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_rsa_pubkey,
        shared_wg: WarpgateProcess,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_rsa_pubkey,
            extra_config='''
            PubkeyAcceptedKeyTypes=ssh-rsa
            ''',
        )

        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            "echo", "123",
            password="123",
            stderr=subprocess.PIPE,
        )

        ssh_client.wait(timeout=timeout)
        assert ssh_client.returncode != 0

        # The request shape of a client that predates `crypto_level`
        ssh_target.options.actual_instance.crypto_level = None
        ssh_target.options.actual_instance.allow_insecure_algos = True
        url = f"https://localhost:{shared_wg.http_port}"
        with admin_client(url) as api:
            api.update_target(ssh_target.id, sdk.TargetDataRequest(
                name=ssh_target.name,
                require_approval=False,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=ssh_target.options,
            ))

        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            "echo", "123",
            password="123",
        )

        stdout, _ = ssh_client.communicate(timeout=timeout)
        assert b"123\n" == stdout

    def test_post_quantum_only_crypto_level(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        url = f"https://localhost:{shared_wg.http_port}"
        for kex, connects in [
            ("curve25519-sha256", False),
            ("sntrup761x25519-sha512@openssh.com", True),
        ]:
            user, ssh_target = setup_user_and_target(
                processes, shared_wg, wg_c_ed25519_pubkey,
                extra_config=f"KexAlgorithms {kex}",
            )

            def echo_through_warpgate():
                return echo_through(
                    processes, shared_wg, user, ssh_target, timeout
                )

            # Reachable at the default level, so a refusal below is the level's
            assert echo_through_warpgate(), kex

            ssh_target.options.actual_instance.crypto_level = (
                sdk.SshCryptoLevel.POSTQUANTUMONLY
            )
            with admin_client(url) as api:
                api.update_target(ssh_target.id, sdk.TargetDataRequest(
                    name=ssh_target.name,
                    require_approval=False,
                    ticket_requests_disabled=False,
                    ticket_require_approval=False,
                    options=ssh_target.options,
                ))

            assert echo_through_warpgate() == connects, kex

    # https://github.com/warp-tech/warpgate/issues/2955
    def test_target_offering_only_nist_ecdh_kex(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey,
            extra_config=(
                "KexAlgorithms "
                "ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521"
            ),
        )

        ssh_client = processes.start_ssh_client(
            f"{user.username}:{ssh_target.name}@localhost",
            "-p",
            str(shared_wg.ssh_port),
            *common_args,
            "echo", "123",
            password="123",
        )

        stdout, _ = ssh_client.communicate(timeout=timeout)
        assert b"123\n" == stdout

    def _send_to_late_readers(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
        channels: int,
        per_channel: int,
        held_at_least: int = 1,
    ):
        """Open `channels` sessions on one connection, each running a target
        command that reads no input until a gate file exists, and send each its
        own stream from a thread. Once every sender is blocked, open the gate
        and collect what each target made of its input.

        Returns (sent while held, total offered, digests the targets computed,
        digests expected)."""
        user, ssh_target = setup_user_and_target(
            processes, shared_wg, wg_c_ed25519_pubkey
        )
        # Generous: the whole transfer is a few tens of MiB on loopback.
        deadline_s = max(timeout, 10) * 6
        gate = f"/tmp/wg-input-gate-{uuid4()}"
        # The gate is created through a session on the same target, over a
        # second connection, so the test does not rely on sharing a filesystem
        # with the target. The poll
        # sleep belongs to the target command, not to the test.
        reader = (
            f"while [ ! -e {gate} ]; do sleep 0.2; done; sha256sum"
        )

        login = f"{user.username}:{ssh_target.name}"
        readers_may_run = False
        sessions = []
        transport = paramiko.Transport(connect_with_small_sndbuf(shared_wg.ssh_port))
        try:
            transport.connect(username=login, password="123")
            readers_may_run = True
            for _ in range(channels):
                sessions.append(run_on_target(transport, reader, deadline_s))
            seeds = [f"channel-{i}-{uuid4()}".encode() for i in range(channels)]
            counters = [0] * channels
            errors = []

            def send(index):
                try:
                    for chunk in input_chunks(seeds[index], per_channel):
                        sessions[index].sendall(chunk)
                        counters[index] += len(chunk)
                    sessions[index].shutdown_write()
                except Exception as e:
                    errors.append(f"channel {index}: {e!r}")

            senders = [
                threading.Thread(target=send, args=(i,), daemon=True)
                for i in range(channels)
            ]
            for sender in senders:
                sender.start()

            held = wait_until_held(
                counters, time.monotonic() + deadline_s, at_least=held_at_least
            )
            assert not errors, errors
            assert all(s.is_alive() for s in senders), (
                "a sender finished while the targets read nothing"
            )

            # On a connection of its own: while Warpgate holds this
            # connection's input it reads nothing more from its socket, so a
            # channel open sent on it would wait behind the held data forever
            # (runs 37714 and 37717 hung exactly there).
            opener_transport = paramiko.Transport(
                connect_with_small_sndbuf(shared_wg.ssh_port)
            )
            try:
                opener_transport.connect(username=login, password="123")
                opener = run_on_target(opener_transport, f"touch {gate}", deadline_s)
                assert exit_status_within(opener, deadline_s) == 0
            finally:
                opener_transport.close()

            end = time.monotonic() + deadline_s
            for sender in senders:
                sender.join(max(0.0, end - time.monotonic()))
            assert not any(s.is_alive() for s in senders), (
                f"input did not finish once the targets read: {counters}"
            )
            assert not errors, errors

            digests = []
            for session in sessions:
                lines = read_to_eof(session).decode().split()
                digests.append(lines[0] if lines else None)

            expected = [input_digest(seed, per_channel) for seed in seeds]
            return held, channels * per_channel, digests, expected
        finally:
            # Close the transport first: with channels held, closing each
            # channel can wait on a connection that is not draining.
            transport.close()
            for session in sessions:
                try:
                    session.close()
                except Exception:
                    pass
            if readers_may_run:
                # However the test ended, the readers' poll loops on the target
                # must end and the gate file must not stay in its /tmp: touch the
                # gate, give every loop time to see it (they poll every 0.2 s),
                # then remove it. On a fresh connection, as the first may be
                # wedged with blocked channels. Best effort, never masks the
                # failure.
                try:
                    cleaner = paramiko.Transport(
                        connect_with_small_sndbuf(shared_wg.ssh_port)
                    )
                    try:
                        cleaner.connect(username=login, password="123")
                        read_to_eof(
                            run_on_target(
                                cleaner,
                                f"touch {gate}; sleep 1; rm -f {gate}",
                                15,
                            )
                        )
                    finally:
                        cleaner.close()
                except Exception:
                    pass

    # 192 MiB through one Python client: about five minutes on a busy machine.
    @pytest.mark.timeout(900)
    def test_input_over_many_channels_is_held_per_channel(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
        record_property,
    ):
        # Many channels on one connection, each sending to a target that reads
        # nothing. Once the targets read, each gets exactly its own stream:
        # nothing is lost and nothing crosses channels.
        #
        # What the client manages to send while the targets read nothing is
        # not only Warpgate's own share: Warpgate forwards to the target as
        # long as the target's channel window is open, and the window that
        # frees is given back to the client (QueuedInput in russh_handler.rs is
        # dropped once written; ChannelWriteHalf::data waits only for the
        # target's window, client/channel_session.rs). Per channel, the target
        # (stock alpine OpenSSH, tests/images/ssh-server) takes its session
        # window of 2 MiB (CHAN_SES_WINDOW_DEFAULT) plus about 64 KiB of pipe
        # buffer. All channels share ONE target connection
        # (RemoteClient.session, client/mod.rs), so sshd's MaxSessions applies
        # to all of them at once. The readers need 32 sessions on it (the gate
        # opener has a connection of its own), but stock sshd allows 10, so the
        # default target config (conftest.py start_ssh_server, and CI's
        # pre-started target) sets MaxSessions 64.
        #
        # Warpgate's own share (russh_handler.rs) is a window per channel that
        # starts at INITIAL_WINDOW and grows, to at most CHANNEL_WINDOW, out of
        # a pool all of the connection's channels share.
        #
        #   INITIAL_WINDOW          = 64 KiB
        #   CHANNEL_WINDOW          = 2 MiB
        #   CONNECTION_WINDOW_POOL  = 16 MiB
        #   downstream per channel  = 2 MiB + 64 KiB
        #
        #   held: 32 x (0.0625 + 2.0625) + 16                  = 84 MiB
        #   bound = 84 MiB + 12 MiB slack                      = 96 MiB
        #
        # The slack is for the TCP buffers in the path. The client's send
        # buffer is pinned (CLIENT_SNDBUF 64 KiB, doubled by Linux to 128 KiB),
        # so what remains is Warpgate's receive side, autotuned up to about
        # 6 MiB, plus a packet or two in flight: about 6.5 MiB of the 12 MiB.
        #   per channel offered: 6 MiB (> 2 + 2.0625 + 1 margin), 192 MiB in all.
        #
        # So 96 MiB is above the correct case by 12 MiB, below what was offered
        # by 96 MiB, and below what a full window for every channel would hold
        # (130 MiB).
        mib = 1024 * 1024
        channels = 32
        initial_window = 64 * 1024
        channel_window = 2 * mib
        window_pool = 16 * mib
        downstream = 2 * mib + 64 * 1024
        slack = 12 * mib
        per_channel = 6 * mib
        bound = channels * (initial_window + downstream) + window_pool + slack
        assert per_channel >= channel_window + downstream + mib
        assert channels * per_channel - bound >= 16 * mib, (
            "the bound no longer separates the connection's limit from no limit"
        )
        # The target takes its own window of every channel's input before any
        # of it waits (the counters count whole 64 KiB chunks, so less one
        # chunk): a total below that is a pause before the input started, not
        # the hold.
        held_at_least = channels * (2 * mib - 65536)
        held, offered, digests, expected = self._send_to_late_readers(
            processes,
            wg_c_ed25519_pubkey,
            shared_wg,
            timeout,
            channels,
            per_channel,
            held_at_least,
        )
        print(f"held={held} offered={offered} bound={bound}")
        record_property("held", held)
        # Passing tests' output is not shown; a warning is, in the summary.
        warnings.warn(f"input held while the targets read nothing: held={held} "
                      f"offered={offered} bound={bound}")
        assert held < bound, (
            f"{held} of {offered} bytes were sent while the targets read none"
        )
        assert digests == expected

    def test_a_stalled_target_holds_only_its_own_channel(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        stall_wg: WarpgateProcess,
        timeout,
    ):
        self._stalled_channel_flow(
            processes, wg_c_ed25519_pubkey, stall_wg, timeout, rekey=False
        )

    def test_a_rekey_during_a_stalled_channel_keeps_the_others_flowing(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        slow_stall_wg: WarpgateProcess,
        timeout,
    ):
        # The same, with a key exchange forced by the client while the first
        # channel is stalled: the others must still get every byte, in order.
        # The stall is 5 s so that the key exchange starts inside it: the 1 s
        # that `wait_until_held` spends confirming the sender is blocked counts
        # against the stall, and with 2 s the exchange often began after the close.
        self._stalled_channel_flow(
            processes, wg_c_ed25519_pubkey, slow_stall_wg, timeout, rekey=True
        )

    def _stalled_channel_flow(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        wg: WarpgateProcess,
        timeout,
        rekey: bool,
    ):
        # One channel whose target reads nothing, and other channels on the
        # SAME connection. The stuck channel's client is held back by that
        # channel's window alone: Warpgate keeps reading the connection, so
        # the others open, send, receive and finish while it stays open, and
        # it is not closed however long its target does not read (the
        # deprecated stall setting of `wg` has no effect).
        user, ssh_target = setup_user_and_target(processes, wg, wg_c_ed25519_pubkey)
        mib = 1024 * 1024
        stuck_total = 24 * mib
        other_total = 8 * mib
        deadline_s = max(timeout, 10) * 6
        login = f"{user.username}:{ssh_target.name}"
        sent = [0]
        errors = []
        stuck = None
        transport = paramiko.Transport(connect_with_small_sndbuf(wg.ssh_port))
        try:
            transport.connect(username=login, password="123")
            # Long enough that the target never ends the channel itself
            # before the checks below.
            stuck = run_on_target(transport, "sleep 600", deadline_s)

            def push():
                try:
                    for chunk in input_chunks(b"stuck", stuck_total):
                        stuck.sendall(chunk)
                        sent[0] += len(chunk)
                    stuck.shutdown_write()
                except Exception as e:
                    errors.append(f"stuck channel: {e!r}")

            pusher = threading.Thread(target=push, daemon=True)
            pusher.start()
            held = wait_until_held(sent, time.monotonic() + deadline_s, quiet=1.0)
            assert held < stuck_total

            if rekey:
                # The key exchange runs while the stuck channel is held: the
                # connection's reader is not stopped by it.
                switches = []

                class _Count(logging.Handler):
                    def emit(self, record):
                        if "Switch to new keys" in record.getMessage():
                            switches.append(record)

                logger = logging.getLogger("paramiko.transport")
                counter, level = _Count(), logger.level
                logger.addHandler(counter)
                logger.setLevel(logging.DEBUG)
                try:
                    transport.renegotiate_keys()
                finally:
                    logger.removeHandler(counter)
                    logger.setLevel(level)
                assert switches, "the key exchange did not complete"

            for index in range(3):
                seed = f"other-{index}-{uuid4()}".encode()
                other = run_on_target(transport, "sha256sum", deadline_s)
                for chunk in input_chunks(seed, other_total):
                    other.sendall(chunk)
                other.shutdown_write()
                lines = read_to_eof(other).decode().split()
                assert lines and lines[0] == input_digest(seed, other_total), (
                    f"channel {index} did not get its own stream through"
                )
                assert exit_status_within(other, deadline_s) == 0

            # The stuck channel is still open and still held to its window:
            # its sender is blocked, not cut off, and the connection is up.
            assert pusher.is_alive(), "the stuck channel's sender was released"
            assert sent[0] < stuck_total, "the stuck channel's input was all taken"
            assert not errors, f"the stuck channel failed: {errors}"
            assert not stuck.closed, "the stuck channel was closed"
            assert transport.is_active()
        finally:
            # Transport first, so that closing the channel cannot wait on a
            # connection that is not draining.
            transport.close()
            if stuck is not None:
                try:
                    stuck.close()
                except Exception:
                    pass

    def test_a_healthy_channel_flows_beside_stuck_channels(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        stall_wg: WarpgateProcess,
        timeout,
    ):
        # Many channels whose targets read nothing hold input in Warpgate
        # between them, about 3 MiB, while none of them fills its own window
        # (it grows as the target takes input). A healthy channel opened afterwards gets every byte through,
        # and nothing is closed: each channel is held back by its own window
        # only, never by the others'.
        #
        # Each stuck channel sends a fixed amount and then stops. The target
        # takes 2 MiB + about 64 KiB per channel (its session window and pipe
        # buffer, see test_input_over_many_channels_is_held_per_channel), so
        # 2.25 MiB sent leaves about 0.19 MiB of each channel in Warpgate. By
        # then the target has taken 2 MiB, which has grown the window to at
        # least 512 KiB, and at least half of that can be used.
        user, ssh_target = setup_user_and_target(processes, stall_wg, wg_c_ed25519_pubkey)
        mib = 1024 * 1024
        stuck_channels = 16
        stuck_total = 36 * 65536  # 2.25 MiB
        other_total = 8 * mib
        deadline_s = max(timeout, 10) * 6
        # The stuck targets read nothing and must outlive the test: one that
        # exits closes its channel, and its sender then fails with "Socket is
        # closed". A fixed 60 s (deadline_s at the default timeout) was
        # shorter than the test where input passes slowly.
        stuck_command = f"sleep {5 * deadline_s}"
        login = f"{user.username}:{ssh_target.name}"
        sent = [0] * stuck_channels
        errors = []
        channels = []
        transport = paramiko.Transport(connect_with_small_sndbuf(stall_wg.ssh_port))
        try:
            transport.connect(username=login, password="123")

            def push(index, channel):
                try:
                    for chunk in input_chunks(f"stuck-{index}".encode(), stuck_total):
                        channel.sendall(chunk)
                        sent[index] += len(chunk)
                except Exception as e:
                    errors.append(f"stuck channel {index}: {e!r}")

            pushers = []
            for index in range(stuck_channels):
                channel = run_on_target(transport, stuck_command, deadline_s)
                channels.append(channel)
                pushers.append(
                    threading.Thread(target=push, args=(index, channel), daemon=True)
                )
            for pusher in pushers:
                pusher.start()
            wait_until_held(sent, time.monotonic() + deadline_s, quiet=1.0)

            seed = f"healthy-{uuid4()}".encode()
            healthy = run_on_target(transport, "sha256sum", deadline_s)
            channels.append(healthy)
            for chunk in input_chunks(seed, other_total):
                healthy.sendall(chunk)
            healthy.shutdown_write()
            lines = read_to_eof(healthy).decode().split()
            assert lines and lines[0] == input_digest(seed, other_total), (
                "the healthy channel did not get its own stream through"
            )
            assert exit_status_within(healthy, deadline_s) == 0

            # Every stuck channel sent all it had (it fits in its window plus
            # the target's), and none was closed.
            for pusher in pushers:
                pusher.join(deadline_s)
            assert not any(p.is_alive() for p in pushers), (
                "a stuck channel's sender is still blocked"
            )
            assert not errors, f"a stuck channel failed: {errors}"
            stuck = channels[:stuck_channels]
            closed = sum(1 for c in stuck if c.closed)
            assert closed == 0, f"{closed} of {stuck_channels} stuck channels were closed"
            assert transport.is_active()
        finally:
            # Transport first, so that closing a channel cannot wait on a
            # connection that is not draining.
            transport.close()
            for channel in channels:
                try:
                    channel.close()
                except Exception:
                    pass

    def test_input_waiting_for_a_connecting_target_is_never_a_stall(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        stall_wg: WarpgateProcess,
        timeout,
    ):
        # `tar c . | ssh host 'tar x'`: the client sends more than a channel's
        # window (64 KiB) while Warpgate is still connecting to the target,
        # which here takes 6 s, three times the deprecated stall setting of
        # `stall_wg` (2 s). Nothing may be closed: the command must get the
        # whole stream.
        real_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(real_port)
        delay = 6.0
        proxy_port, stop_proxy = start_delay_proxy(
            (target_host(real_port), real_port), delay
        )
        try:
            user, ssh_target = setup_user_and_target(
                processes,
                stall_wg,
                wg_c_ed25519_pubkey,
                ssh_port=proxy_port,
                host="127.0.0.1",
            )
            mib = 1024 * 1024
            total = 8 * mib
            seed = f"connecting-{uuid4()}".encode()
            deadline_s = max(timeout, 10) * 6
            client = processes.start_ssh_client(
                f"{user.username}:{ssh_target.name}@localhost",
                "-p",
                str(stall_wg.ssh_port),
                *common_args,
                "sha256sum",
                password="123",
            )
            output = []
            reader = threading.Thread(
                target=lambda: output.append(client.stdout.read()), daemon=True
            )
            reader.start()

            def feed():
                try:
                    for chunk in input_chunks(seed, total):
                        client.stdin.write(chunk)
                    client.stdin.close()
                except Exception as e:
                    output.append(f"feeding failed: {e!r}".encode())

            started = time.monotonic()
            feeder = threading.Thread(target=feed, daemon=True)
            feeder.start()
            reader.join(deadline_s)
            assert not reader.is_alive(), "the command did not finish"
            assert client.wait(timeout=deadline_s) == 0
            assert time.monotonic() - started >= delay, "the target was not delayed"
            lines = output[0].decode().split()
            assert lines and lines[0] == input_digest(seed, total), (
                "the stream was cut while the target was connecting"
            )
        finally:
            stop_proxy()

    def test_a_slow_reader_that_keeps_taking_input_is_never_closed(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        stall_wg: WarpgateProcess,
        timeout,
    ):
        # The target takes 64 KiB every 0.1 s, so the upload takes far longer
        # than the deprecated stall setting of `stall_wg` (2 s): nothing may be
        # closed, nothing lost.
        user, ssh_target = setup_user_and_target(
            processes, stall_wg, wg_c_ed25519_pubkey
        )
        chunks = 112
        total = chunks * 65536
        deadline_s = max(timeout, 10) * 6
        reader = (
            f"f=$(mktemp); n=0; while [ $n -lt {chunks} ]; do "
            "dd bs=65536 count=1 iflag=fullblock 2>/dev/null; sleep 0.1; "
            'n=$((n+1)); done > "$f"; sha256sum < "$f"; wc -c < "$f"'
        )
        seed = f"slow-{uuid4()}".encode()
        transport = paramiko.Transport(connect_with_small_sndbuf(stall_wg.ssh_port))
        try:
            transport.connect(
                username=f"{user.username}:{ssh_target.name}", password="123"
            )
            channel = run_on_target(transport, reader, deadline_s)
            started = time.monotonic()
            for chunk in input_chunks(seed, total):
                channel.sendall(chunk)
            channel.shutdown_write()
            lines = read_to_eof(channel).decode().split()
            elapsed = time.monotonic() - started
            assert lines and lines[0] == input_digest(seed, total), (
                f"the target took {lines[-1:]} of {total} bytes"
            )
            assert elapsed > 6, f"the upload was not slow enough to matter: {elapsed}s"
            assert transport.is_active()
        finally:
            transport.close()

    def test_a_late_reader_gets_every_byte_in_order(
        self,
        processes: ProcessManager,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
        timeout,
    ):
        # The target starts reading only after the client has been held back.
        # It must then receive the whole stream: the SHA-256 of what it read
        # matches that of what was sent, which covers loss, repeats and order.
        # The held-back assertion only proves the client was not allowed to send
        # everything at once (input is not accepted without limit); the exact
        # size of what is held is bounded by the per-channel test above.
        per_channel = 24 * 1024 * 1024
        held, offered, digests, expected = self._send_to_late_readers(
            processes, wg_c_ed25519_pubkey, shared_wg, timeout, 1, per_channel
        )
        assert held < offered, (
            f"the client was not held back: {held} of {offered} bytes sent early"
        )
        assert digests == expected
