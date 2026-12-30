"""With `http.unknown_host_url` set, a page opened on a host under the external
host that no target is bound to goes to that address, whatever session or
ticket the request carries."""

from uuid import uuid4

import pytest
import requests

from tests.conftest import ProcessManager, WarpgateProcess

from .api_client import admin_client, sdk
from .test_http_common import *  # noqa
from .test_http_handoff import (
    NAVIGATE,
    SESSION_COOKIE,
    _bare,
    _browser,
    _cookie,
    _echo_target,
    _served_by,
)
from .test_http_user_auth_oidc import _resolve_hosts_to_localhost
from .util import wait_port


MAIN_HOST = "warpgate.unknown.test"
UNKNOWN_HOST_URL = f"https://www.{MAIN_HOST}/unknown-address"


@pytest.fixture(scope="module")
def unknown_wg(processes: ProcessManager):
    # A target with no hostname can be served on an unknown host, so that a
    # ticket for it is worth something there.
    wg = processes.start_wg(
        config_patch={
            "external_host": MAIN_HOST,
            "http": {
                "unknown_host_url": UNKNOWN_HOST_URL,
                "serve_unbound_http_targets": True,
            },
        }
    )
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    yield wg


class Test:
    def test_a_page_on_an_unknown_host_goes_to_the_configured_address(
        self,
        echo_server_port,
        unknown_wg: WarpgateProcess,
    ):
        port = unknown_wg.http_port
        tag = uuid4().hex[:8]
        bound_name = f"bound-{tag}.{MAIN_HOST}"
        free_name = f"free-{tag}.{MAIN_HOST}"
        own_name = f"www.{MAIN_HOST}"
        with _resolve_hosts_to_localhost(MAIN_HOST, bound_name, free_name, own_name):
            self._check(
                echo_server_port,
                f"https://{MAIN_HOST}:{port}",
                f"https://{bound_name}:{port}",
                f"https://{free_name}:{port}",
                f"https://{own_name}:{port}",
            )

    def _check(self, echo_server_port, url, bound_url, free_url, own_url):
        with admin_client(url) as api:
            role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
            other_role = api.create_role(sdk.RoleDataRequest(name=f"role-{uuid4()}"))
            user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
            api.create_password_credential(
                user.id, sdk.NewPasswordCredential(password="123")
            )
            api.add_user_role(user.id, role.id)
            other = _echo_target(api, echo_server_port, role, "other")
            # The user has no role for the bound target.
            _echo_target(
                api,
                echo_server_port,
                other_role,
                "bound",
                bound_url.removeprefix("https://"),
            )
            ticket = api.create_ticket(
                sdk.CreateTicketRequest(
                    target_name=other.name, username=user.username, number_of_uses=1
                )
            ).secret

        session = _browser()
        response = session.post(
            f"{url}/@warpgate/api/auth/login",
            json={"username": user.username, "password": "123"},
        )
        assert response.status_code == 201
        # The main host's session, sent to other hosts by hand: a browser
        # would keep it to the main host.
        stray = f"{SESSION_COOKIE}={_cookie(session, SESSION_COOKIE, url)}"

        free_host = free_url.removeprefix("https://")
        expected = f"{UNKNOWN_HOST_URL}?host={free_host.replace(':', '%3A')}"

        def redirected(response):
            assert response.status_code == 303, response.text
            assert response.headers["location"] == expected
            assert response.headers["cache-control"] == "no-store"
            assert response.headers["strict-transport-security"] == "max-age=31536000"
            assert "set-cookie" not in response.headers

        for path in (
            "/",
            "/some/path?token=secret",
            f"/?warpgate-target={other.name}",
            f"/?warpgate-ticket={ticket}",
            "/@warpgate",
            "/@warpgate/api/info",
        ):
            for cookie in (None, stray, f"{SESSION_COOKIE}=unknown"):
                redirected(_bare(f"{free_url}{path}", cookie, NAVIGATE))
        redirected(
            _bare(f"{free_url}/", None, {**NAVIGATE, "X-Warpgate-Ticket": ticket})
        )

        # Those page loads spent no use of the ticket: its only one is left.
        response = _bare(f"{free_url}/?warpgate-ticket={ticket}")
        assert _served_by(response) == ["other"]

        # Not a page load: as without the setting.
        assert _bare(f"{free_url}/").status_code == 401
        assert _bare(f"{free_url}/@warpgate/api/info").status_code == 404
        response = requests.post(
            f"{free_url}/", headers=NAVIGATE, verify=False, allow_redirects=False
        )
        assert response.headers["location"].startswith("/@warpgate#/login?")

        # Warpgate's own host serves its pages.
        response = session.get(f"{url}/", headers=NAVIGATE, allow_redirects=False)
        assert response.status_code == 307, response.text
        assert response.headers["location"] == "/@warpgate"

        # The address's own host, bound to nothing: the login page, not itself.
        response = _bare(f"{own_url}/", None, NAVIGATE)
        assert response.status_code == 307, response.text
        assert response.headers["location"] == f"{url}/@warpgate#/login"

        # A host bound to a target the user has no role for: its sign-in.
        for cookie in (None, stray):
            response = _bare(f"{bound_url}/", cookie, NAVIGATE)
            assert response.status_code == 303, response.text
            assert response.headers["location"].startswith(
                f"{url}/@warpgate/handoff/start?"
            )
