"""The self-service ticket request endpoints take a web session only: a user's
API token is refused on both, while the same call from a web session is not
refused for auth reasons."""

from uuid import uuid4

import requests

from .api_client import admin_client, sdk
from .conftest import WarpgateProcess
from .test_api import _create_user_api_token


def test_ticket_request_endpoints_refuse_user_api_token(shared_wg: WarpgateProcess):
    url = f"https://localhost:{shared_wg.http_port}"
    base = f"{url}/@warpgate/api"
    username = f"user-{uuid4()}"
    with admin_client(url) as api:
        user = api.create_user(sdk.CreateUserRequest(username=username))
        api.create_password_credential(
            user.id, sdk.NewPasswordCredential(password="123")
        )

    token = _create_user_api_token(url, username, "123")
    token_headers = {"X-Warpgate-Token": token}
    missing_id = uuid4()

    # A user API token is refused on both endpoints.
    for path, body in [
        ("/ticket-requests", {"target_name": "anything"}),
        (f"/ticket-requests/{missing_id}/activate", None),
    ]:
        resp = requests.post(
            f"{base}{path}", json=body, headers=token_headers, verify=False
        )
        assert resp.status_code == 401, (path, resp.status_code, resp.text)

    # The same calls from a web session get past authentication.
    session = requests.Session()
    session.verify = False
    login = session.post(
        f"{base}/auth/login", json={"username": username, "password": "123"}
    )
    login.raise_for_status()
    for path, body in [
        ("/ticket-requests", {"target_name": "anything"}),
        (f"/ticket-requests/{missing_id}/activate", None),
    ]:
        resp = session.post(f"{base}{path}", json=body)
        assert resp.status_code not in (401, 403), (path, resp.status_code, resp.text)
