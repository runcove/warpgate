"""What a user's API token may do in the admin API.

A user's API token is limited to the read-only views (sessions, recordings),
whatever admin roles the user holds; the user's web session keeps them. Users
listed in `http.api_token_service_users` keep their full admin permissions on
their tokens, except over their own account, which no token changes. The
built-in admin token is not affected.
"""

from uuid import uuid4

import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .test_api import _create_user_api_token, _create_user_with_role, _ssh_target_request
from .test_ticket_requests import _default_params
from .util import wait_port

PUBLIC_KEY = (
    "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBKL5C+OCN2hAbPoR+mwG4M402Z0XVDOuV5k7n6zCRIMsgnYiyz6a61Zcw/RRHoQAb7ndqUyk8eAi9gjPEiGq2d0="
)
# Taken from the request model, so a permission added later is granted here too
# and the refusals below are always the token's, not a missing grant's.
ALL_ADMIN_PERMISSIONS = {
    name: True
    for name in sdk.AdminRoleDataRequest.model_fields
    if name not in ("name", "description")
}


def _full_admin(api):
    """A password user holding an admin role with every permission."""
    role = api.create_admin_role(
        sdk.AdminRoleDataRequest(
            name=f"full-admin-{uuid4()}", description="", **ALL_ADMIN_PERMISSIONS
        )
    )
    return _create_user_with_role(api, role.id)


def _web_session(url: str, username: str) -> requests.Session:
    session = requests.Session()
    session.verify = False
    session.post(
        f"{url}/@warpgate/api/auth/login",
        json={"username": username, "password": "123"},
    ).raise_for_status()
    return session


def _status(call) -> int:
    try:
        call()
    except sdk.ApiException as e:
        return e.status
    return 200


def test_admin_user_token_cannot_write_admin_api(processes: ProcessManager):
    service_name = f"svc-{uuid4()}"
    wg = processes.start_wg(
        config_patch={"http": {"api_token_service_users": [service_name]}}
    )
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    url = f"https://localhost:{wg.http_port}"

    with admin_client(url) as api:
        admin = _full_admin(api)
        service = api.create_user(sdk.CreateUserRequest(username=service_name))
        api.create_password_credential(
            service.id, sdk.NewPasswordCredential(password="123")
        )
        role = api.create_admin_role(
            sdk.AdminRoleDataRequest(
                name=f"svc-admin-{uuid4()}", description="", **ALL_ADMIN_PERMISSIONS
            )
        )
        api.add_user_admin_role(service.id, role.id)
        target = api.create_target(_ssh_target_request(f"target-{uuid4()}"))

    admin_token = _create_user_api_token(url, admin.username, "123")
    service_token = _create_user_api_token(url, service.username, "123")

    def ticket_request():
        return sdk.CreateTicketRequest(
            username=admin.username, target_name=target.name
        )

    # The admin's user token: read-only views only. The credential write
    # targets another user's account, so only the read-only mask refuses it,
    # not the own-account rule.
    with admin_client(url, token=admin_token) as by_token:
        by_token.get_sessions()
        assert (
            _status(
                lambda: by_token.create_password_credential(
                    service.id, sdk.NewPasswordCredential(password="456")
                )
            )
            == 403
        )
        assert _status(lambda: by_token.create_ticket(ticket_request())) == 403
        assert (
            _status(lambda: by_token.update_parameters(_default_params())) == 403
        )
        assert (
            _status(
                lambda: by_token.generate_ssh_own_key(
                    sdk.GenerateSSHClientKeyRequest(
                        label=f"key-{uuid4()}",
                        kind=sdk.SSHClientKeyKind.ED25519,
                    )
                )
            )
            == 403
        )
        assert _status(lambda: by_token.sync_gitops(sdk.SyncGitopsRequest())) == 403
        assert _status(lambda: by_token.release_target(target.id)) == 403

    # The same user's web session keeps the admin rights.
    session = _web_session(url, admin.username)
    api = f"{url}/@warpgate/admin/api"
    assert (
        session.post(
            f"{api}/tickets",
            json={"username": admin.username, "target_name": target.name},
        ).status_code
        // 100
        == 2
    )
    assert (
        session.post(
            f"{api}/users/{admin.id}/credentials/passwords",
            json={"password": "123"},
        ).status_code
        // 100
        == 2
    )

    # The built-in admin token is untouched.
    with admin_client(url) as api_admin:
        api_admin.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
        api_admin.create_ticket(ticket_request())

    # A listed service user's token keeps its admin rights...
    with admin_client(url, token=service_token) as by_service:
        by_service.create_ticket(ticket_request())
        by_service.create_target(_ssh_target_request(f"svc-target-{uuid4()}"))

        # ...but not over its own account.
        assert (
            _status(
                lambda: by_service.create_password_credential(
                    service.id, sdk.NewPasswordCredential(password="456")
                )
            )
            == 403
        )
        assert (
            _status(
                lambda: by_service.create_public_key_credential(
                    service.id,
                    sdk.NewPublicKeyCredential(
                        label="own", openssh_public_key=PUBLIC_KEY
                    ),
                )
            )
            == 403
        )
        # Another user's account is still open to it.
        by_service.create_password_credential(
            admin.id, sdk.NewPasswordCredential(password="789")
        )

    # ...and not over the self-service ticket and login approval endpoints.
    token_headers = {"X-Warpgate-Token": service_token}
    base = f"{url}/@warpgate/api"
    for path, body in [
        ("/ticket-requests", {"target_name": target.name}),
        (f"/ticket-requests/{uuid4()}/activate", None),
        (f"/auth/state/{uuid4()}/approve", {"scope": "Once"}),
    ]:
        refused = requests.post(
            f"{base}{path}", json=body, headers=token_headers, verify=False
        )
        assert refused.status_code == 401, (path, refused.text)
