"""`POST /@warpgate/api/auth/sign-out`: a form on a target's own host ends the
whole sign-in, on that host and on the control plane, and sends the browser on
to end the one at the SSO provider.

Only for a target with `sign_out_return` set, and only from its own origin.
"""

import ssl
import time
from contextlib import contextmanager
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import uuid4

import pytest
import requests
from websocket import (
    WebSocketConnectionClosedException,
    WebSocketTimeoutException,
    create_connection,
)

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .oidc_provider import CLIENT_ID, OidcProvider
from .test_http_common import *  # noqa
from .test_http_handoff import (
    FETCH,
    MAIN_HOST,
    NAVIGATE,
    SESSION_COOKIE,
    _cookie,
    hand_off,
)
from .test_http_user_auth_oidc import _browser, _resolve_hosts_to_localhost
from .util import wait_port

EMAIL = "user@example.com"
PROVIDER = "test-oidc"
RETURN_PATH = "/signed-out"
SIGN_OUT = "/@warpgate/api/auth/sign-out"


@pytest.fixture(scope="module")
def idp():
    with OidcProvider(EMAIL, time.time(), sign_out=True) as provider:
        yield provider


@pytest.fixture(scope="module")
def sign_out_wg(processes: ProcessManager, idp):
    wg = processes.start_wg(
        config_patch={
            "external_host": MAIN_HOST,
            "sso_providers": [idp.config(PROVIDER)],
        }
    )
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    yield wg


class Setup:
    """One user with an SSO sign-in, and three targets on their own hosts:
    `app` and the public `public` with `sign_out_return`, `plain` without."""

    def __init__(self, wg, idp, echo_server_port):
        port = wg.http_port
        tag = uuid4().hex[:8]
        self.idp = idp
        self.echo_server_port = echo_server_port
        self.names = [
            MAIN_HOST,
            *(f"{label}-{tag}.{MAIN_HOST}" for label in ("app", "plain", "public")),
        ]
        self.main_url, self.app_url, self.plain_url, self.public_url = (
            f"https://{name}:{port}" for name in self.names
        )

    @contextmanager
    def hosts(self):
        with _resolve_hosts_to_localhost(*self.names):
            with admin_client(self.main_url) as api:
                role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
                self._target(api, role, self.app_url, RETURN_PATH)
                self._target(api, role, self.plain_url, None)
                self._target(api, role, self.public_url, RETURN_PATH, public=True)
                user = api.create_user(
                    sdk.CreateUserRequest(username=f"user-{uuid4()}")
                )
                api.create_sso_credential(
                    user.id, sdk.NewSsoCredential(email=EMAIL, provider=PROVIDER)
                )
                api.add_user_role(user.id, role.id)
            self.username = user.username
            try:
                yield self
            finally:
                # The next test's user has the same address at the provider.
                with admin_client(self.main_url) as api:
                    api.delete_user(user.id)

    def _target(self, api, role, url, sign_out_return, public=False):
        target = api.create_target(
            sdk.TargetDataRequest(
                name=f"echo-{uuid4()}",
                require_approval=False,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=sdk.TargetOptions(
                    sdk.TargetOptionsTargetHTTPOptions(
                        kind="Http",
                        headers={},
                        url=f"http://localhost:{self.echo_server_port}",
                        tls=sdk.Tls(mode=sdk.TlsMode.DISABLED, verify=False),
                        external_host=urlsplit(url).netloc,
                        public=public,
                        sign_out_return=sign_out_return,
                    )
                ),
            )
        )
        api.add_target_role(target.id, role.id)

    def signed_in(self, *urls):
        """A browser signed in through the provider, with a session on the
        host of each of `urls`."""
        browser = _browser()
        start = browser.get(
            f"{self.main_url}/@warpgate/api/sso/providers/{PROVIDER}/start"
        )
        assert start.status_code == 200, start.text
        at_provider = requests.get(start.json()["url"], allow_redirects=False)
        back = browser.get(at_provider.headers["location"], allow_redirects=False)
        assert back.status_code // 100 == 3, back.text
        assert "login_error" not in back.headers["location"]
        for url in urls:
            hand_off(browser, self.main_url, url)
        self.assert_signed_in(browser, *urls)
        return browser

    def begin_sign_in(self, browser, url, path="/page"):
        """What a public target's page does to have its visitor signed in: it
        sends the browser through the handoff's begin route."""
        address = f"{url}/@warpgate/handoff/begin?{urlencode({'next': path})}"
        # To the control plane, back with a token, and to the page.
        for _ in range(3):
            response = browser.get(address, headers=NAVIGATE, allow_redirects=False)
            assert response.status_code == 303, (address, response.text)
            address = response.headers["location"]
        assert address == f"{url}{path}"

    def sign_out(self, browser, url, origin, **form):
        """The form post as a browser sends it from a page of `origin`."""
        headers = dict(NAVIGATE)
        if origin is not None:
            headers["Origin"] = origin
        # An empty form still says what it is.
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        return browser.post(
            f"{url}{SIGN_OUT}", data=form, headers=headers, allow_redirects=False
        )

    def username_on_control_plane(self, browser):
        response = browser.get(f"{self.main_url}/@warpgate/api/info")
        assert response.status_code == 200, response.text
        return response.json().get("username")

    def assert_signed_in(self, browser, *urls):
        assert self.username_on_control_plane(browser) == self.username
        for url in urls:
            response = browser.get(f"{url}/page", headers=FETCH, allow_redirects=False)
            assert response.status_code == 200, (url, response.text)

    def assert_signed_out(self, browser, *urls):
        assert self.username_on_control_plane(browser) is None
        for url in urls:
            response = browser.get(f"{url}/page", headers=FETCH, allow_redirects=False)
            assert response.status_code == 401, (url, response.text)


@pytest.fixture
def setup(sign_out_wg, idp, echo_server_port):
    with Setup(sign_out_wg, idp, echo_server_port).hosts() as setup:
        yield setup


def _headers_seen(browser, url, path="/page", headers=FETCH):
    """The `x-warpgate-` headers the target gets with a request it answers."""
    response = browser.get(f"{url}{path}", headers=headers, allow_redirects=False)
    assert response.status_code == 200, response.text
    seen = response.json()
    assert seen["path"] == path
    return {
        name.lower(): value
        for name, value in seen["headers"]
        if name.lower().startswith("x-warpgate-")
    }


def _open_websocket(browser, url):
    ws = create_connection(
        f"{url.replace('https', 'wss', 1)}/socket",
        cookie=f"{SESSION_COOKIE}={_cookie(browser, SESSION_COOKIE, url)}",
        sslopt={"cert_reqs": ssl.CERT_NONE},
    )
    _assert_open(ws)
    return ws


def _assert_open(ws):
    ws.settimeout(10)
    ws.send("test")
    assert ws.recv() == "test"


def _assert_closes(ws):
    ws.settimeout(0.25)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            if ws.recv() == "":
                return
        except (WebSocketConnectionClosedException, ConnectionError):
            return
        except WebSocketTimeoutException:
            continue
    raise AssertionError("the WebSocket is still open")


class TestHTTPSignOut:
    def test_signs_out_everywhere_and_goes_on_to_the_provider(self, setup):
        browser = setup.signed_in(setup.app_url, setup.plain_url)
        for _ in range(2):
            seen = _headers_seen(browser, setup.app_url)
            assert seen["x-warpgate-sign-out"] == "all, gateway"
        ws = _open_websocket(browser, setup.app_url)

        response = setup.sign_out(browser, setup.app_url, setup.app_url)

        assert response.status_code == 303, response.text
        address, _, query = response.headers["location"].partition("?")
        assert address == setup.idp.sign_out_url
        query = parse_qs(query)
        assert query["post_logout_redirect_uri"] == [f"{setup.app_url}{RETURN_PATH}"]
        assert query["client_id"] == [CLIENT_ID]
        assert query["id_token_hint"][0]
        # The address holds the login's ID token: nowhere but in the header.
        assert query["id_token_hint"][0] not in response.text
        assert "no-store" in response.headers["cache-control"]
        assert response.headers["referrer-policy"] == "no-referrer"

        # The other target's host as well: its session came from the same login.
        setup.assert_signed_out(browser, setup.app_url, setup.plain_url)
        _assert_closes(ws)

    def test_a_second_press_goes_on_to_the_provider_too(self, setup):
        """As in a double click: the browser follows the second answer only."""
        browser = setup.signed_in(setup.app_url)
        cookie = _cookie(browser, SESSION_COOKIE, setup.app_url)

        setup.sign_out(browser, setup.app_url, setup.app_url)
        assert _cookie(browser, SESSION_COOKIE, setup.app_url) == cookie
        setup.assert_signed_out(browser, setup.app_url)
        response = setup.sign_out(browser, setup.app_url, setup.app_url)

        assert response.status_code == 303, response.text
        address, _, query = response.headers["location"].partition("?")
        assert address == setup.idp.sign_out_url
        query = parse_qs(query)
        assert query["post_logout_redirect_uri"] == [f"{setup.app_url}{RETURN_PATH}"]
        assert query["client_id"] == [CLIENT_ID]
        # The ID token went with the login, so the provider asks the user.
        assert "id_token_hint" not in query

        # A browser without that cookie is told that nothing ended.
        other = setup.sign_out(_browser(), setup.app_url, setup.app_url)
        assert (
            other.headers["location"] == f"{setup.app_url}{RETURN_PATH}?ended=none"
        )

    def test_scope_gateway_leaves_the_provider_alone(self, setup):
        browser = setup.signed_in(setup.app_url)

        response = setup.sign_out(
            browser, setup.app_url, setup.app_url, scope="gateway"
        )

        assert response.status_code == 303, response.text
        assert (
            response.headers["location"]
            == f"{setup.app_url}{RETURN_PATH}?provider=kept"
        )
        setup.assert_signed_out(browser, setup.app_url)

    @pytest.mark.parametrize(
        "origin",
        [None, "null", "https://elsewhere.example", "control plane", "other target"],
    )
    def test_another_origin_signs_nobody_out(self, setup, origin):
        origin = {
            "control plane": setup.main_url,
            "other target": setup.plain_url,
        }.get(origin, origin)
        browser = setup.signed_in(setup.app_url)
        ws = _open_websocket(browser, setup.app_url)

        response = setup.sign_out(browser, setup.app_url, origin)

        assert response.status_code == 303, response.text
        assert (
            response.headers["location"] == f"{setup.app_url}{RETURN_PATH}?ended=none"
        )
        setup.assert_signed_in(browser, setup.app_url)
        _assert_open(ws)
        ws.close()

    def test_a_target_without_the_option_has_no_sign_out(self, setup):
        browser = setup.signed_in(setup.plain_url)
        assert "x-warpgate-sign-out" not in _headers_seen(browser, setup.plain_url)

        response = setup.sign_out(browser, setup.plain_url, setup.plain_url)

        assert response.status_code == 404, response.text
        setup.assert_signed_in(browser, setup.plain_url)

    def test_another_browser_of_the_user_stays_signed_in(self, setup):
        browser = setup.signed_in(setup.app_url)
        other = setup.signed_in(setup.app_url)
        ws = _open_websocket(other, setup.app_url)

        response = setup.sign_out(browser, setup.app_url, setup.app_url)

        assert response.status_code == 303, response.text
        setup.assert_signed_out(browser, setup.app_url)
        setup.assert_signed_in(other, setup.app_url)
        _assert_open(ws)
        ws.close()

    def test_a_public_target_serves_the_return_page_to_the_signed_out(self, setup):
        browser = setup.signed_in()
        setup.begin_sign_in(browser, setup.public_url)
        seen = _headers_seen(browser, setup.public_url)
        assert seen["x-warpgate-username"] == setup.username
        assert seen["x-warpgate-sign-out"] == "all, gateway"

        response = setup.sign_out(browser, setup.public_url, setup.public_url)

        assert response.status_code == 303, response.text
        address, _, query = response.headers["location"].partition("?")
        assert address == setup.idp.sign_out_url
        return_page = f"{setup.public_url}{RETURN_PATH}"
        assert parse_qs(query)["post_logout_redirect_uri"] == [return_page]
        # Served as a page load, with no sign-in begun and no user named.
        assert _headers_seen(browser, setup.public_url, RETURN_PATH, NAVIGATE) == {}
        assert setup.username_on_control_plane(browser) is None
