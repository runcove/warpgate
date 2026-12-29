"""A minimal OpenID Connect provider run inside the test process.

Unlike the `oidc-server-mock` container, the test decides when the user "last
signed in" (the ID token's `auth_time`), so an old sign-in needs no waiting,
and it needs no docker. It signs one user in without a login page.
"""

import base64
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse
from uuid import uuid4

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .util import alloc_port

CLIENT_ID = "warpgate-test"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64_int(value: int) -> str:
    return _b64(value.to_bytes((value.bit_length() + 7) // 8, "big"))


class OidcProvider:
    """`signed_in_at` is the unix time of the user's sign-in at the provider.
    A request with `prompt=login` signs them in again, now. With `sign_out`
    the metadata names a sign-out address (`end_session_endpoint`); nothing
    answers there, for a test that reads the redirect to it."""

    def __init__(self, email: str, signed_in_at: float, sign_out: bool = False):
        self.email = email
        self.signed_in_at = signed_in_at
        self.sign_out = sign_out
        self.port = alloc_port()
        self.issuer = f"http://localhost:{self.port}"
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._nonces: dict[str, str] = {}

        provider = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                url = urlparse(self.path)
                if url.path == "/.well-known/openid-configuration":
                    self._json(provider._discovery())
                elif url.path == "/jwks":
                    self._json(provider._jwks())
                elif url.path == "/authorize":
                    self.send_response(302)
                    self.send_header(
                        "Location", provider._authorize(parse_qs(url.query))
                    )
                    self.end_headers()
                else:
                    self.send_error(404)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                form = parse_qs(self.rfile.read(length).decode())
                if self.path != "/token":
                    self.send_error(404)
                    return
                self._json(provider._token(form["code"][0]))

            def _json(self, body):
                data = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self._server = ThreadingHTTPServer(("localhost", self.port), Handler)

    def __enter__(self):
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_):
        self._server.shutdown()
        self._server.server_close()

    def config(self, name: str) -> dict:
        """This provider as an `sso_providers` entry."""
        return {
            "name": name,
            "label": name,
            "provider": {
                "type": "custom",
                "client_id": CLIENT_ID,
                "client_secret": "warpgate-test-secret",
                "issuer_url": self.issuer,
                "scopes": ["openid", "email"],
            },
        }

    @property
    def sign_out_url(self) -> str:
        return f"{self.issuer}/logout"

    def _discovery(self):
        metadata = {
            "issuer": self.issuer,
            "authorization_endpoint": f"{self.issuer}/authorize",
            "token_endpoint": f"{self.issuer}/token",
            "jwks_uri": f"{self.issuer}/jwks",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        }
        if self.sign_out:
            metadata["end_session_endpoint"] = self.sign_out_url
        return metadata

    def _jwks(self):
        public = self._key.public_key().public_numbers()
        return {
            "keys": [
                {
                    "kty": "RSA",
                    "use": "sig",
                    "alg": "RS256",
                    "kid": "test",
                    "n": _b64_int(public.n),
                    "e": _b64_int(public.e),
                }
            ]
        }

    def _authorize(self, query) -> str:
        if query.get("prompt") == ["login"]:
            self.signed_in_at = time.time()
        code = str(uuid4())
        self._nonces[code] = query["nonce"][0]
        answer = urlencode({"code": code, "state": query["state"][0]})
        return f"{query['redirect_uri'][0]}?{answer}"

    def _token(self, code: str):
        now = int(time.time())
        header = {"alg": "RS256", "typ": "JWT", "kid": "test"}
        claims = {
            "iss": self.issuer,
            "aud": CLIENT_ID,
            "sub": "1",
            "iat": now,
            "exp": now + 600,
            "nonce": self._nonces.pop(code),
            "auth_time": int(self.signed_in_at),
            "email": self.email,
        }
        signed = ".".join(_b64(json.dumps(part).encode()) for part in (header, claims))
        signature = self._key.sign(
            signed.encode(), padding.PKCS1v15(), hashes.SHA256()
        )
        return {
            "access_token": str(uuid4()),
            "token_type": "Bearer",
            "expires_in": 600,
            "id_token": f"{signed}.{_b64(signature)}",
        }
