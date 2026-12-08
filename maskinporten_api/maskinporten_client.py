import base64
import re
import threading

import requests
from cryptography.hazmat.primitives.serialization import pkcs12
from fastapi import status
from okdata.aws.ssm import get_secret

from maskinporten_api.jwt_client import (
    JWTAuthClient,
    JWTConfig,
    MaskinportenConnectionError,
    MaskinportenEndpointConfigError,
)
from maskinporten_api.util import getenv
from models import MaskinportenEnvironment, Organization
from resources.errors import DigdirClientErrorResponse, ErrorResponse


class UnsupportedOrganizationError(Exception):
    def __init__(self, org):
        super().__init__(f"Organization '{org}' is not supported")


class UnsupportedEnvironmentError(Exception):
    def __init__(self, env):
        super().__init__(f"Maskinporten environment '{env}' is not supported")


class TooManyKeysError(Exception):
    def __init__(self, client_id, max_keys):
        super().__init__(
            f"Client '{client_id}' already has the maximum number of registered keys: {max_keys}"
        )


class KeyNotFoundError(Exception):
    def __init__(self, client_id, key_id):
        super().__init__(f"Key '{key_id}' not found for client '{client_id}'")


_ENVIRONMENTS = {
    MaskinportenEnvironment.test: {
        "oidc_wellknown": "https://test.maskinporten.no/.well-known/oauth-authorization-server",
        "issuer": "https://test.maskinporten.no/",
        "maskinporten_clients": "https://api.test.samarbeid.digdir.no/api/v1/clients",
    },
    MaskinportenEnvironment.prod: {
        "oidc_wellknown": "https://maskinporten.no/.well-known/oauth-authorization-server",
        "issuer": "https://maskinporten.no/",
        "maskinporten_clients": "https://api.samarbeid.digdir.no/api/v1/clients",
    },
}


class EnvConfig:
    env: MaskinportenEnvironment
    oidc_wellknown: str
    issuer: str
    maskinporten_clients_endpoint: str

    def __init__(self, org: Organization, env: MaskinportenEnvironment):
        self.org = org
        self.env = env

        if not hasattr(Organization, org):
            raise UnsupportedOrganizationError(org)

        try:
            env_config = _ENVIRONMENTS[env]
        except KeyError:
            raise UnsupportedEnvironmentError(env)

        self.oidc_wellknown = env_config["oidc_wellknown"]
        self.issuer = env_config["issuer"]
        self.maskinporten_clients_endpoint = env_config["maskinporten_clients"]

    def maskinporten_admin_client_id(self):
        return getenv(
            f"MASKINPORTEN_ADMIN_{self.org.upper()}_CLIENT_ID_{self.env.upper()}"
        )

    def certificate(self):
        return get_secret(
            f"/dataplatform/maskinporten/{self.org}-certificate-{self.env}.part1"
        ) + get_secret(
            f"/dataplatform/maskinporten/{self.org}-certificate-{self.env}.part2"
        )

    def certificate_password(self):
        return get_secret(
            f"/dataplatform/maskinporten/{self.org}-certificate-password-{self.env}"
        )


# The new version of Digdir's Maskinporten API published 2025-05-22 has
# stricter validation checks on client keys; a `use` field is now
# required. This function can be used to patch existing keys that don't have
# `use` fields in a transitional phase. This function can be deleted after some
# time, when all active keys have been migrated.
def _jwk_ensure_use_sig(jwk):
    return {**jwk, "use": "sig"}


def _is_client_error_response(response):
    return 400 <= response.status_code <= 499


class MaskinportenClient:
    # The maximum number of keys that a Maskinporten client will hold. This is
    # a restriction in Maskinporten itself.
    MAX_KEYS = 5

    org: Organization = None

    def __init__(self, org: Organization, env: MaskinportenEnvironment):
        env_config = EnvConfig(org, env)
        self.org = org

        private_key, certificate, _ = pkcs12.load_key_and_certificates(
            base64.b64decode(env_config.certificate()),
            env_config.certificate_password().encode("utf-8"),
        )

        jwt_config = JWTConfig(
            issuer=env_config.maskinporten_admin_client_id(),
            certificate=certificate,
            private_key=private_key,
        )

        try:
            self.client = JWTAuthClient(
                jwt_config, env_config.oidc_wellknown, env_config.issuer
            )
        except MaskinportenEndpointConfigError as e:
            raise ErrorResponse(status.HTTP_500_INTERNAL_SERVER_ERROR, str(e))

        self.base_url = env_config.maskinporten_clients_endpoint
        self._delete_client_key_lock = threading.Lock()

    @staticmethod
    def _slugify(s):
        return re.sub("[^-a-zæøå0-9 ]", "", s.lower()).strip(" ").replace(" ", "-")

    @staticmethod
    def _capitalize_first(s):
        return s[0].upper() + s[1:] if len(s) > 0 else ""

    def make_client_name(self, env, team_name, provider, integration):
        """Return a fitting client name.

        ID-porten clients receive special treatment since their names are
        visible in the authentication dialogue for end users.
        """
        return (
            "Oslo kommune - {}{}".format(
                self._capitalize_first(integration), " - test" if env == "test" else ""
            )
            if provider == "idporten"
            else f"{self.org.upper()} - okdata-{self._slugify(team_name)}-{provider}-{self._slugify(integration)} - {env}"
        )

    def _make_client_description(self, env, team_name, provider, integration):
        """Return a fitting client description.

        ID-porten clients receive special treatment here too. Normally we
        namespace clients using the name field (e.g. "DIG -
        okdata-team-krr-some-app - prod"), but since ID-porten names are
        visible to end users, we move that namespacing part into the
        description field instead.
        """
        return (
            f"{self.org.upper()} - okdata-{self._slugify(team_name)}-{provider}-{self._slugify(integration)} - {env}"
            if provider == "idporten"
            else f"{provider.capitalize()}-klient for {integration} ({team_name})"
        )

    def create_maskinporten_client(self, env, team_name, provider, integration, scopes):
        params = {
            "client_name": self.make_client_name(env, team_name, provider, integration),
            "description": self._make_client_description(
                env, team_name, provider, integration
            ),
            "scopes": scopes,
            "token_endpoint_auth_method": "private_key_jwt",
            "grant_types": ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
            "integration_type": "maskinporten",
            "application_type": "web",
        }

        try:
            return self._request("POST", ["idporten:dcr.write"], json=params)
        except requests.HTTPError as e:
            if _is_client_error_response(e.response):
                raise DigdirClientErrorResponse(e.response)
            raise

    def create_idporten_client(
        self,
        env,
        team_name,
        provider,
        integration,
        client_uri,
        redirect_uris,
        post_logout_redirect_uris,
        frontchannel_logout_uri=None,
    ):
        params = {
            "application_type": "web",
            "client_name": self.make_client_name(env, team_name, provider, integration),
            "client_uri": str(client_uri),
            "description": self._make_client_description(
                env, team_name, provider, integration
            ),
            "code_challenge_method": "S256",
            "frontchannel_logout_session_required": True,
            "frontchannel_logout_uri": str(frontchannel_logout_uri),
            "grant_types": ["authorization_code", "refresh_token"],
            "integration_type": "idporten",
            "post_logout_redirect_uris": [str(u) for u in post_logout_redirect_uris],
            "redirect_uris": [str(u) for u in redirect_uris],
            "refresh_token_usage": "ONETIME",
            "scopes": ["openid", "profile"],
            "sso_disabled": False,
            "token_endpoint_auth_method": "private_key_jwt",
        }

        try:
            return self._request("POST", ["idporten:dcr.write"], json=params)
        except requests.HTTPError as e:
            if _is_client_error_response(e.response):
                raise DigdirClientErrorResponse(e.response)
            raise

    def get_client(self, client_id: str):
        return self._request("GET", ["idporten:dcr.read"], f"/{client_id}")

    def get_clients(self):
        return self._request("GET", ["idporten:dcr.read"])

    def update_client(self, client: dict, changes: dict):
        """Update `client` with `changes`.

        `client` is the client as returned by `get_client`. Digdir replaces the
        whole client on update, so it's sent back in full with `changes`
        applied. Fields left out would otherwise be lost.
        """
        params = {
            # Digdir asks for the timestamps to be left out, and a client
            # secret can't be set this way.
            **{
                field: value
                for field, value in client.items()
                if field not in ("created", "last_updated", "client_secret")
            },
            **changes,
        }

        try:
            return self._request(
                "PUT",
                ["idporten:dcr.write"],
                f"/{client['client_id']}",
                json=params,
            )
        except requests.HTTPError as e:
            if _is_client_error_response(e.response):
                raise DigdirClientErrorResponse(e.response)
            raise

    def delete_client(self, client_id: str):
        return self._request("DELETE", ["idporten:dcr.write"], f"/{client_id}")

    def create_client_key(self, client_id: str, jwk: dict):
        existing_jwks = self.get_client_keys(client_id).json().get("keys", [])

        if len(existing_jwks) >= self.MAX_KEYS:
            raise TooManyKeysError(client_id, self.MAX_KEYS)

        try:
            return self._request(
                "POST",
                ["idporten:dcr.write"],
                f"/{client_id}/jwks",
                # We need to send every existing key together with the new one,
                # otherwise all the existing keys are deleted.
                json={"keys": [jwk, *map(_jwk_ensure_use_sig, existing_jwks)]},
            )
        except requests.HTTPError as e:
            if _is_client_error_response(e.response):
                raise DigdirClientErrorResponse(e.response)
            raise

    def delete_client_key(self, client_id, key_id):
        self._delete_client_key_lock.acquire()

        try:
            existing_jwks = self.get_client_keys(client_id).json().get("keys", [])
            updated_jwks = [
                _jwk_ensure_use_sig(jwk)
                for jwk in existing_jwks
                if jwk["kid"] != key_id
            ]

            if len(existing_jwks) == len(updated_jwks):
                raise KeyNotFoundError(client_id, key_id)

            if len(updated_jwks) == 0:
                # When deleting the last key, we need to DELETE instead of
                # POST-ing an empty `keys` object.
                return self._request(
                    "DELETE",
                    ["idporten:dcr.write"],
                    f"/{client_id}/jwks",
                )

            return self._request(
                "POST",
                ["idporten:dcr.write"],
                f"/{client_id}/jwks",
                json={"keys": updated_jwks},
            )
        finally:
            self._delete_client_key_lock.release()

    def get_client_keys(self, client_id: str):
        return self._request(
            "GET",
            ["idporten:dcr.read"],
            f"/{client_id}/jwks",
        )

    def _request(self, method, scopes, path="", json=None):
        try:
            access_token = self.client.get_access_token(scopes)
        except MaskinportenConnectionError as e:
            raise ErrorResponse(status.HTTP_503_SERVICE_UNAVAILABLE, str(e))

        try:
            response = requests.request(
                method,
                f"{self.base_url}{path}",
                headers={
                    "Accept": "*/*",
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {access_token}",
                },
                json=json,
                timeout=(3.05, 15),
            )
        except requests.exceptions.Timeout as e:
            raise ErrorResponse(status.HTTP_503_SERVICE_UNAVAILABLE, str(e))

        response.raise_for_status()

        return response
