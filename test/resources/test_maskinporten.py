import os
from datetime import datetime
from unittest.mock import patch

import pytest
import requests_mock
from boto3.dynamodb.conditions import Key
from freezegun import freeze_time

from maskinporten_api.audit import _slack_message_payload, _unapproved_client_payload
from maskinporten_api.auto_rotate import clients_to_rotate
from maskinporten_api.maskinporten_client import EnvConfig, _jwk_ensure_use_sig
from maskinporten_api.permissions import client_resource_name
from resources import maskinporten
from test.mock_utils import mock_access_token_generation_requests
from test.resources.conftest import (
    get_mock_user,
    idporten_client_response,
    preapprove,
    team_id,
    valid_client_token,
)

CLIENTS_ENDPOINT = EnvConfig("dig", "test").maskinporten_clients_endpoint
OKDATA_PERMISSION_API_URL = os.environ["OKDATA_PERMISSION_API_URL"]
SLACK_WEBHOOK_URL = "http://hooks.slack.arpa/services/123"
PRE_APPROVAL_WEBHOOK_URL = "http://hooks.slack.arpa/services/456"


def test_jwk_ensure_use_sig():
    assert _jwk_ensure_use_sig({"foo": "bar"}) == {"foo": "bar", "use": "sig"}
    assert _jwk_ensure_use_sig({"foo": "bar", "use": "sig"}) == {
        "foo": "bar",
        "use": "sig",
    }


def test_create_client(
    maskinporten_create_client_body,
    maskinporten_create_client_response,
    user_team_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    mocker,
):
    with requests_mock.Mocker(real_http=True) as rm:
        mock_user = get_mock_user("janedoe")
        mock_access_token_generation_requests(rm)

        rm.post(
            CLIENTS_ENDPOINT,
            json=maskinporten_create_client_response,
        )

        teams_api_matcher = rm.get(
            f"{OKDATA_PERMISSION_API_URL}/teams/{team_id}",
            json=user_team_response,
        )
        permissions_api_matcher = rm.post(
            f"{OKDATA_PERMISSION_API_URL}/permissions",
        )
        audit_notify_matcher = rm.post(SLACK_WEBHOOK_URL)

        created_client = mock_client.post(
            "/clients",
            json=maskinporten_create_client_body,
            headers={"Authorization": mock_user.bearer_token},
        ).json()

    client = {
        "client_id": "d1427568-1eba-1bf2-59ed-1c4af065f30e",
        "client_name": "my-team-freg-testing",
        "description": "Freg-klient for testing (My team)",
        "scopes": ["folkeregister:deling/offentligmedhjemmel"],
        "created": "2021-09-15T10:20:43+02:00",
        "last_updated": "2021-09-15T10:20:43+02:00",
        "active": True,
        "org": "dig",
        "integration_type": "maskinporten",
    }
    assert created_client == client

    teams_request = teams_api_matcher.last_request
    assert teams_request.headers["Authorization"] == f"Bearer {mock_user.access_token}"

    permissions_request = permissions_api_matcher.last_request
    assert (
        permissions_request.headers["Authorization"] == f"Bearer {valid_client_token}"
    )
    resource_name = client_resource_name(
        maskinporten_create_client_body["env"], client["client_id"]
    )
    assert permissions_request.json() == {
        "owner": {
            "user_id": user_team_response["name"],
            "user_type": "team",
        },
        "resource_name": resource_name,
    }

    table = mock_dynamodb.Table("maskinporten-audit-trail")
    audit_log_entry = table.query(KeyConditionExpression=Key("Id").eq(resource_name))[
        "Items"
    ][0]
    assert audit_log_entry["Action"] == "create"

    assert audit_notify_matcher.last_request.json() == _slack_message_payload(
        "Client created",
        client["client_name"],
        maskinporten_create_client_body["env"],
        client["scopes"],
    )


def test_create_client_idporten(
    idporten_create_client_body,
    idporten_create_client_response,
    user_team_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    mocker,
):
    with requests_mock.Mocker(real_http=True) as rm:
        mock_user = get_mock_user("janedoe")
        mock_access_token_generation_requests(rm)

        rm.post(CLIENTS_ENDPOINT, json=idporten_create_client_response)

        teams_api_matcher = rm.get(
            f"{OKDATA_PERMISSION_API_URL}/teams/{team_id}",
            json=user_team_response,
        )
        permissions_api_matcher = rm.post(
            f"{OKDATA_PERMISSION_API_URL}/permissions",
        )
        audit_notify_matcher = rm.post(SLACK_WEBHOOK_URL)

        created_client = mock_client.post(
            "/clients",
            json=idporten_create_client_body,
            headers={"Authorization": mock_user.bearer_token},
        ).json()

    client = {
        "client_id": "1a7a504d-bb4c-239d-1469-61e220c3bcb6",
        "client_name": "my-team-idporten-testing",
        "description": "Test client",
        "scopes": ["openid", "profile"],
        "created": "2024-01-01T20:00:00+00:00",
        "last_updated": "2024-01-01T20:00:00+00:00",
        "active": True,
        "org": "dig",
        "integration_type": "idporten",
        "frontchannel_logout_uri": "http://localhost:8000/auth/logout",
        "redirect_uris": ["http://localhost:8000/auth/callback"],
        "post_logout_redirect_uris": ["http://localhost:8000/"],
    }
    assert created_client == client

    teams_request = teams_api_matcher.last_request
    assert teams_request.headers["Authorization"] == f"Bearer {mock_user.access_token}"

    permissions_request = permissions_api_matcher.last_request
    assert (
        permissions_request.headers["Authorization"] == f"Bearer {valid_client_token}"
    )
    resource_name = client_resource_name(
        idporten_create_client_body["env"], client["client_id"]
    )
    assert permissions_request.json() == {
        "owner": {
            "user_id": user_team_response["name"],
            "user_type": "team",
        },
        "resource_name": resource_name,
    }

    table = mock_dynamodb.Table("maskinporten-audit-trail")
    audit_log_entry = table.query(KeyConditionExpression=Key("Id").eq(resource_name))[
        "Items"
    ][0]
    assert audit_log_entry["Action"] == "create"

    assert audit_notify_matcher.last_request.json() == _slack_message_payload(
        "Client created",
        client["client_name"],
        idporten_create_client_body["env"],
        client["scopes"],
    )


def test_create_client_rollback(
    maskinporten_create_client_body,
    maskinporten_create_client_response,
    user_team_response,
    mock_authorizer,
    mock_client,
    mock_ssm,
    mock_dynamodb,
    mocker,
):
    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        create_client_matcher = rm.post(
            CLIENTS_ENDPOINT,
            json=maskinporten_create_client_response,
        )
        rm.get(
            f"{OKDATA_PERMISSION_API_URL}/teams/{team_id}",
            json=user_team_response,
        )
        rm.post(f"{OKDATA_PERMISSION_API_URL}/permissions", status_code=403)
        delete_client_matcher = rm.delete(
            f"{CLIENTS_ENDPOINT}/{maskinporten_create_client_response['client_id']}"
        )
        res = mock_client.post(
            "/clients",
            json=maskinporten_create_client_body,
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 500
    assert create_client_matcher.called_once
    assert delete_client_matcher.called_once


def test_create_client_no_create_permission(
    maskinporten_create_client_body,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    mocker,
):
    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.post(CLIENTS_ENDPOINT, json={"foo": "bar"})
        res = mock_client.post(
            "/clients",
            json=maskinporten_create_client_body,
            headers={"Authorization": get_mock_user("homersimpson").bearer_token},
        )

    assert res.status_code == 403


def test_create_client_not_team_member(
    maskinporten_create_client_body,
    user_team_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    mocker,
):
    with requests_mock.Mocker(real_http=True) as rm:
        mock_user = get_mock_user("janedoe")
        mock_access_token_generation_requests(rm)

        create_client_matcher = rm.post(
            CLIENTS_ENDPOINT, json=maskinporten_create_client_body
        )
        user_team_response["is_member"] = False
        rm.get(
            f"{OKDATA_PERMISSION_API_URL}/teams/{team_id}",
            json=user_team_response,
        )
        res = mock_client.post(
            "/clients",
            json=maskinporten_create_client_body,
            headers={"Authorization": mock_user.bearer_token},
        )

    assert create_client_matcher.call_count == 0
    assert res.status_code == 403


def test_create_client_403_from_permission_api(
    maskinporten_create_client_body,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    mocker,
):
    with requests_mock.Mocker(real_http=True) as rm:
        mock_user = get_mock_user("janedoe")
        mock_access_token_generation_requests(rm)

        create_client_matcher = rm.post(
            CLIENTS_ENDPOINT, json=maskinporten_create_client_body
        )
        rm.get(f"{OKDATA_PERMISSION_API_URL}/teams/{team_id}", status_code=403)

        res = mock_client.post(
            "/clients",
            json=maskinporten_create_client_body,
            headers={"Authorization": mock_user.bearer_token},
        )

    assert create_client_matcher.call_count == 0
    assert res.status_code == 403


def test_create_client_team_lookup_fail(
    maskinporten_create_client_body,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    mocker,
):
    with requests_mock.Mocker(real_http=True) as rm:
        mock_user = get_mock_user("janedoe")
        mock_access_token_generation_requests(rm)

        create_client_matcher = rm.post(
            CLIENTS_ENDPOINT, json=maskinporten_create_client_body
        )
        rm.get(f"{OKDATA_PERMISSION_API_URL}/teams/{team_id}", status_code=500)

        res = mock_client.post(
            "/clients",
            json=maskinporten_create_client_body,
            headers={"Authorization": mock_user.bearer_token},
        )

    assert create_client_matcher.call_count == 0
    assert res.status_code == 500


def test_create_client_invalid_team_id(
    maskinporten_create_client_body,
    mock_authorizer,
    mock_ssm,
    mock_client,
):
    body = maskinporten_create_client_body
    body["team_id"] = "invalid#-team-id-123"

    res = mock_client.post(
        "/clients",
        json=body,
        headers={"Authorization": get_mock_user("janedoe").bearer_token},
    )
    assert res.status_code == 400
    assert (
        res.json()["message"]
        == "body.team_id: Invalid team ID (Input should be a valid UUID, invalid character: found `i` at 0)"
    )


def test_create_client_invalid_redirect_uri(
    idporten_create_client_body,
    mock_authorizer,
    mock_ssm,
    mock_client,
):
    body = idporten_create_client_body
    body["redirect_uris"] = ["http://localhost", "not a URI"]

    res = mock_client.post(
        "/clients",
        json=body,
        headers={"Authorization": get_mock_user("janedoe").bearer_token},
    )
    assert res.status_code == 400
    assert res.json()["message"].startswith("body.redirect_uris.1: ")


def test_create_client_no_scopes(
    maskinporten_create_client_body,
    mock_authorizer,
    mock_ssm,
    mock_client,
):
    res = mock_client.post(
        "/clients",
        json={**maskinporten_create_client_body, "scopes": []},
        headers={"Authorization": get_mock_user("janedoe").bearer_token},
    )

    assert res.status_code == 400
    assert res.json()["message"].startswith(
        "Invalid data provided for client type: scopes: "
    )


@pytest.mark.parametrize(
    "provider,scopes,unknown",
    [
        ("freg", ["folkeregister:deling/offentligmedhjemmel", "foo:bar"], "foo:bar"),
        # A known scope, but for another provider.
        (
            "krr",
            ["folkeregister:deling/offentligmedhjemmel"],
            "folkeregister:deling/offentligmedhjemmel",
        ),
        # An empty scope. DynamoDB rejects empty key values, so looking it up
        # by key would fail.
        ("freg", [""], ""),
    ],
)
def test_create_client_unknown_scopes(
    provider,
    scopes,
    unknown,
    maskinporten_create_client_body,
    user_team_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
):
    body = {**maskinporten_create_client_body, "provider": provider, "scopes": scopes}

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        create_client_matcher = rm.post(CLIENTS_ENDPOINT, json={})
        rm.get(
            f"{OKDATA_PERMISSION_API_URL}/teams/{team_id}",
            json=user_team_response,
        )
        res = mock_client.post(
            "/clients",
            json=body,
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 400
    assert res.json()["message"] == (
        f"Unknown scopes for provider '{provider}': '{unknown}'"
    )
    assert not create_client_matcher.called


def test_create_client_preapproved(
    maskinporten_create_client_body,
    maskinporten_create_client_response,
    user_team_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    pre_approval_in_test,
):
    preapprove(mock_dynamodb, maskinporten_create_client_body["scopes"])

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.post(CLIENTS_ENDPOINT, json=maskinporten_create_client_response)
        rm.get(
            f"{OKDATA_PERMISSION_API_URL}/teams/{team_id}",
            json=user_team_response,
        )
        rm.post(f"{OKDATA_PERMISSION_API_URL}/permissions")
        slack_matcher = rm.post(SLACK_WEBHOOK_URL)
        alert_matcher = rm.post(PRE_APPROVAL_WEBHOOK_URL)

        res = mock_client.post(
            "/clients",
            json=maskinporten_create_client_body,
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 201
    assert "keys_allowed_from" not in res.json()
    # Only the ordinary notification is sent.
    assert not alert_matcher.called
    assert slack_matcher.call_count == 1
    assert slack_matcher.last_request.json()["blocks"][0]["text"]["text"] == (
        "Client created"
    )


# A Tuesday at 10:00 local time.
@freeze_time("2026-11-24T09:00:00+00:00")
def test_create_client_not_preapproved(
    maskinporten_create_client_body,
    maskinporten_create_client_response,
    user_team_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    pre_approval_in_test,
):
    # Pre-approved for something, but not for the scope in question.
    preapprove(mock_dynamodb, ["krr:global/kontaktinformasjon.read"])

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.post(CLIENTS_ENDPOINT, json=maskinporten_create_client_response)
        rm.get(
            f"{OKDATA_PERMISSION_API_URL}/teams/{team_id}",
            json=user_team_response,
        )
        rm.post(f"{OKDATA_PERMISSION_API_URL}/permissions")
        slack_matcher = rm.post(SLACK_WEBHOOK_URL)
        alert_matcher = rm.post(PRE_APPROVAL_WEBHOOK_URL)

        res = mock_client.post(
            "/clients",
            json=maskinporten_create_client_body,
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )
        request_log = [(r.method, r.url.rstrip("/")) for r in rm.request_history]

    assert res.status_code == 201
    # The waiting period counts from when the client was created at Digdir.
    assert res.json()["keys_allowed_from"] == "2021-09-16T10:20:43+02:00"

    assert alert_matcher.call_count == 1
    assert alert_matcher.last_request.json() == _unapproved_client_payload(
        "foobar",
        "janedoe",
        "DIG - okdata-foobar-freg-testing - test",
        "test",
        ["folkeregister:deling/offentligmedhjemmel"],
        datetime.fromisoformat("2026-11-25T10:00:00+01:00"),
    )
    assert slack_matcher.call_count == 1
    assert slack_matcher.last_request.json()["blocks"][0]["text"]["text"] == (
        "Client created"
    )
    # The alert must be out before the client is created.
    assert request_log.index(("POST", PRE_APPROVAL_WEBHOOK_URL)) < request_log.index(
        ("POST", CLIENTS_ENDPOINT)
    )


def test_create_client_not_preapproved_alert_fails(
    maskinporten_create_client_body,
    user_team_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    pre_approval_in_test,
):
    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        create_client_matcher = rm.post(CLIENTS_ENDPOINT, json={})
        rm.get(
            f"{OKDATA_PERMISSION_API_URL}/teams/{team_id}",
            json=user_team_response,
        )
        rm.post(PRE_APPROVAL_WEBHOOK_URL, status_code=500)

        res = mock_client.post(
            "/clients",
            json=maskinporten_create_client_body,
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 500
    assert "No client was created" in res.json()["message"]
    assert not create_client_matcher.called


def test_create_client_idporten_not_preapproved(
    idporten_create_client_body,
    idporten_create_client_response,
    user_team_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    pre_approval_in_test,
):
    # Pre-approved for a scope, but not for ID-porten.
    preapprove(mock_dynamodb, ["folkeregister:deling/offentligmedhjemmel"])

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.post(CLIENTS_ENDPOINT, json=idporten_create_client_response)
        rm.get(
            f"{OKDATA_PERMISSION_API_URL}/teams/{team_id}",
            json=user_team_response,
        )
        rm.post(f"{OKDATA_PERMISSION_API_URL}/permissions")
        rm.post(SLACK_WEBHOOK_URL)
        alert_matcher = rm.post(PRE_APPROVAL_WEBHOOK_URL)

        res = mock_client.post(
            "/clients",
            json=idporten_create_client_body,
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 201
    assert "keys_allowed_from" in res.json()

    assert alert_matcher.call_count == 1
    alert = alert_matcher.last_request.json()
    assert alert["blocks"][0]["text"]["text"] == "Ny klient uten forhåndsgodkjenning"
    assert alert["blocks"][2]["text"]["text"] == "*Ikke forhåndsgodkjent:*\nID-porten"


def test_create_client_idporten_preapproved(
    idporten_create_client_body,
    idporten_create_client_response,
    user_team_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    pre_approval_in_test,
):
    preapprove(mock_dynamodb, idporten=True)

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.post(CLIENTS_ENDPOINT, json=idporten_create_client_response)
        rm.get(
            f"{OKDATA_PERMISSION_API_URL}/teams/{team_id}",
            json=user_team_response,
        )
        rm.post(f"{OKDATA_PERMISSION_API_URL}/permissions")
        slack_matcher = rm.post(SLACK_WEBHOOK_URL)
        alert_matcher = rm.post(PRE_APPROVAL_WEBHOOK_URL)

        res = mock_client.post(
            "/clients",
            json=idporten_create_client_body,
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 201
    assert "keys_allowed_from" not in res.json()
    assert not alert_matcher.called
    assert slack_matcher.call_count == 1


def test_list_clients(
    mock_client, mock_authorizer, maskinporten_get_clients_response, mock_ssm
):
    with requests_mock.Mocker(real_http=True) as rm:
        mock_user = get_mock_user("janedoe")
        mock_access_token_generation_requests(rm)
        rm.get(CLIENTS_ENDPOINT, json=maskinporten_get_clients_response)
        rm.get(
            f"{OKDATA_PERMISSION_API_URL}/my_permissions",
            json=mock_user.permissions_api_my_permissions_response,
        )
        response = mock_client.get(
            "/clients/test",
            headers={"Authorization": mock_user.bearer_token},
        )

    assert response.json() == [
        {
            "client_id": "d1427568-1eba-1bf2-59ed-1c4af065f30e",
            "client_name": "my-team-freg-testing",
            "description": "Freg-klient for testing (My team)",
            "scopes": ["folkeregister:deling/offentligmedhjemmel"],
            "created": "2021-09-15T10:20:43+02:00",
            "last_updated": "2021-09-15T10:20:43+02:00",
            "active": True,
            "org": "dig",
            "integration_type": "maskinporten",
        }
    ]


def test_list_clients_no_permissions(
    mock_client, mock_authorizer, maskinporten_get_clients_response, mock_ssm
):
    with requests_mock.Mocker(real_http=True) as rm:
        mock_user = get_mock_user("homersimpson")
        mock_access_token_generation_requests(rm)
        rm.get(CLIENTS_ENDPOINT, json=maskinporten_get_clients_response)
        rm.get(
            f"{OKDATA_PERMISSION_API_URL}/my_permissions",
            json=mock_user.permissions_api_my_permissions_response,
        )
        response = mock_client.get(
            "/clients/test",
            headers={"Authorization": mock_user.bearer_token},
        )

        assert response.status_code == 200
        assert len(response.json()) == 0


def test_list_clients_unauthorized(
    mock_client, mock_authorizer, maskinporten_get_clients_response, mock_ssm
):
    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.get(CLIENTS_ENDPOINT, json=maskinporten_get_clients_response)
        response = mock_client.get(
            "/clients/test",
            headers={"Authorization": get_mock_user("nibbler").bearer_token},
        )

        assert response.status_code == 403
        assert response.json()["message"] == "Forbidden"


def test_list_clients_validation_error(
    mock_client, mock_authorizer, maskinporten_get_clients_response, mock_ssm
):
    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.get(CLIENTS_ENDPOINT, json=maskinporten_get_clients_response)
        response = mock_client.get(
            "/clients/hest",
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert response.status_code == 400
    assert (
        response.json()["message"]
        == "path.env: Unsupported Maskinporten environment. Must be one of: test, prod"
    )


@pytest.fixture
def idporten_get_client_response():
    return {
        **idporten_client_response(
            "d1427568-1eba-1bf2-59ed-1c4af065f30e", "Oslo kommune - Testing - test"
        ),
        "redirect_uris": [
            "http://localhost:8000/auth/callback",
            "https://example.org/old",
        ],
    }


def test_update_client(
    idporten_get_client_response, mock_authorizer, mock_ssm, mock_client, mock_dynamodb
):
    env = "test"
    client = idporten_get_client_response
    client_id = client["client_id"]
    updated_client = {
        **client,
        "frontchannel_logout_uri": "https://example.org/logout",
        "redirect_uris": [
            "http://localhost:8000/auth/callback",
            "https://example.org/",
        ],
        "last_updated": "2024-02-01T20:00:00.000Z",
    }
    changes = [
        "frontchannel_logout_uri: changed from http://localhost:8000/auth/logout to "
        "https://example.org/logout",
        "redirect_uris: removed https://example.org/old",
        "redirect_uris: added https://example.org/",
    ]

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.get(f"{CLIENTS_ENDPOINT}/{client_id}", json=client)
        update_matcher = rm.put(f"{CLIENTS_ENDPOINT}/{client_id}", json=updated_client)
        audit_notify_matcher = rm.post(SLACK_WEBHOOK_URL)

        res = mock_client.patch(
            f"/clients/{env}/{client_id}",
            json={
                "frontchannel_logout_uri": "https://example.org/logout",
                "redirect_uris": {
                    "add": ["https://example.org"],
                    "remove": ["https://example.org/old"],
                },
            },
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 200
    assert res.json() == {
        "client_id": client_id,
        "client_name": "Oslo kommune - Testing - test",
        "description": "Test client",
        "scopes": ["openid", "profile"],
        "created": "2024-01-01T20:00:00+00:00",
        "last_updated": "2024-02-01T20:00:00+00:00",
        "active": True,
        "org": "dig",
        "integration_type": "idporten",
        "frontchannel_logout_uri": "https://example.org/logout",
        "redirect_uris": [
            "http://localhost:8000/auth/callback",
            "https://example.org/",
        ],
        "post_logout_redirect_uris": ["http://localhost:8000/"],
    }

    # The whole client must be sent back, also the parts that aren't changed,
    # as Digdir otherwise would drop them.
    assert update_matcher.last_request.json() == {
        field: value
        for field, value in updated_client.items()
        if field not in ("created", "last_updated")
    }

    table = mock_dynamodb.Table("maskinporten-audit-trail")
    audit_log_entry = table.query(
        KeyConditionExpression=Key("Id").eq(client_resource_name(env, client_id))
    )["Items"][0]
    assert audit_log_entry["Action"] == "update"
    assert audit_log_entry["User"] == "janedoe"
    assert audit_log_entry["Changes"] == changes

    assert audit_notify_matcher.last_request.json() == _slack_message_payload(
        "Client updated", client["client_name"], env, client["scopes"], changes
    )


@pytest.mark.parametrize(
    "body",
    [
        {},
        # Already as asked for.
        {
            "redirect_uris": {
                "add": ["http://localhost:8000/auth/callback"],
                "remove": ["http://localhost:8000/gone"],
            },
            "post_logout_redirect_uris": {"add": [], "remove": []},
            "frontchannel_logout_uri": "http://localhost:8000/auth/logout",
        },
    ],
)
def test_update_client_no_changes(
    idporten_get_client_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    body,
):
    client = idporten_get_client_response
    client_id = client["client_id"]

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.get(f"{CLIENTS_ENDPOINT}/{client_id}", json=client)
        update_matcher = rm.put(f"{CLIENTS_ENDPOINT}/{client_id}")
        audit_notify_matcher = rm.post(SLACK_WEBHOOK_URL)

        res = mock_client.patch(
            f"/clients/test/{client_id}",
            json=body,
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 200
    assert res.json()["redirect_uris"] == client["redirect_uris"]
    assert not update_matcher.called
    assert not audit_notify_matcher.called
    assert not mock_dynamodb.Table("maskinporten-audit-trail").scan()["Items"]


def test_update_client_keeps_existing_uris_as_they_are(
    idporten_get_client_response, mock_authorizer, mock_ssm, mock_client, mock_dynamodb
):
    # Neither of these come out the same if they're parsed as URLs and written
    # back, so this fails if the existing URIs aren't passed on untouched.
    existing_uris = ["https://Example.org", "http://localhost:8000"]
    client = {**idporten_get_client_response, "redirect_uris": existing_uris}
    client_id = client["client_id"]
    new_uris = [*existing_uris, "https://example.org/callback"]

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.get(f"{CLIENTS_ENDPOINT}/{client_id}", json=client)
        update_matcher = rm.put(
            f"{CLIENTS_ENDPOINT}/{client_id}",
            json={**client, "redirect_uris": new_uris},
        )
        rm.post(SLACK_WEBHOOK_URL)

        res = mock_client.patch(
            f"/clients/test/{client_id}",
            json={"redirect_uris": {"add": ["https://example.org/callback"]}},
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 200
    assert update_matcher.last_request.json()["redirect_uris"] == new_uris


def test_update_client_client_secret(
    idporten_get_client_response, mock_authorizer, mock_ssm, mock_client, mock_dynamodb
):
    client = {**idporten_get_client_response, "client_secret": "hunter2"}
    client_id = client["client_id"]

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.get(f"{CLIENTS_ENDPOINT}/{client_id}", json=client)
        update_matcher = rm.put(
            f"{CLIENTS_ENDPOINT}/{client_id}",
            json={**client, "frontchannel_logout_uri": "https://example.org/logout"},
        )
        rm.post(SLACK_WEBHOOK_URL)

        with patch.object(maskinporten.logger, "info") as log_info:
            res = mock_client.patch(
                f"/clients/test/{client_id}",
                json={"frontchannel_logout_uri": "https://example.org/logout"},
                headers={"Authorization": get_mock_user("janedoe").bearer_token},
            )

    assert res.status_code == 200
    # The secret is neither logged nor sent back to Digdir.
    assert "hunter2" not in str(log_info.call_args_list)
    assert "sso_disabled" in str(log_info.call_args_list)
    assert "client_secret" not in update_matcher.last_request.json()


@pytest.mark.parametrize(
    "body",
    [
        {"redirect_uris": {"add": ["https://example.com/callback"]}},
        {"post_logout_redirect_uris": {"add": ["https://example.com"]}},
        {"frontchannel_logout_uri": "https://example.com/logout"},
        # One URI on a new domain is enough.
        {
            "redirect_uris": {
                "add": ["https://app.example.org/new", "https://example.com/callback"]
            }
        },
        # These only look like they belong to the client's domain or localhost.
        {"redirect_uris": {"add": ["https://app.example.org.example.com/callback"]}},
        {"redirect_uris": {"add": ["https://app.example.org@example.com/callback"]}},
        {"redirect_uris": {"add": ["http://localhost.example.com/callback"]}},
    ],
)
def test_update_client_new_domain(
    idporten_get_client_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    body,
):
    client = {
        **idporten_get_client_response,
        "redirect_uris": ["https://app.example.org/callback"],
    }
    client_id = client["client_id"]

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.get(f"{CLIENTS_ENDPOINT}/{client_id}", json=client)
        update_matcher = rm.put(f"{CLIENTS_ENDPOINT}/{client_id}")
        audit_notify_matcher = rm.post(SLACK_WEBHOOK_URL)

        res = mock_client.patch(
            f"/clients/test/{client_id}",
            json=body,
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 400
    message = res.json()["message"]
    assert "example.com/" in message
    assert "https://app.example.org/new" not in message
    assert "Please contact Dataspeilet" in message
    assert not update_matcher.called
    assert not audit_notify_matcher.called
    assert not mock_dynamodb.Table("maskinporten-audit-trail").scan()["Items"]


@pytest.mark.parametrize(
    "uri",
    [
        # A new path, a new subdomain and the domain itself.
        "https://app.example.org/new",
        "https://other.example.org/callback",
        "https://example.org/callback",
        # The domain of the client's post logout redirect URI.
        "https://app.example.net/callback",
        # Always allowed, as it leads to the user's own machine.
        "http://localhost:3000/callback",
    ],
)
def test_update_client_allowed_domain(
    idporten_get_client_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    uri,
):
    old_uri = "https://app.example.org/callback"
    client = {
        **idporten_get_client_response,
        "frontchannel_logout_uri": "https://app.example.org/logout",
        "redirect_uris": [old_uri],
        "post_logout_redirect_uris": ["https://example.net/"],
    }
    client_id = client["client_id"]

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.get(f"{CLIENTS_ENDPOINT}/{client_id}", json=client)
        update_matcher = rm.put(
            f"{CLIENTS_ENDPOINT}/{client_id}", json={**client, "redirect_uris": [uri]}
        )
        rm.post(SLACK_WEBHOOK_URL)

        res = mock_client.patch(
            f"/clients/test/{client_id}",
            # The old URI is replaced, to see that its domain is still known.
            json={"redirect_uris": {"add": [uri], "remove": [old_uri]}},
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 200
    assert update_matcher.last_request.json()["redirect_uris"] == [uri]


@pytest.mark.parametrize(
    "uri,domain",
    [
        ("https://www.example.org/callback", "example.org"),
        ("https://Example.org", "example.org"),
        ("https://tjeneste.oslo.kommune.no/callback", "oslo.kommune.no"),
        # Anyone can get a name under "azurewebsites.net".
        ("https://foo.azurewebsites.net/callback", "foo.azurewebsites.net"),
        ("http://localhost:8000/callback", "localhost"),
        ("http://127.0.0.1:8000/callback", "127.0.0.1"),
        ("http://[::1]:8000/callback", "::1"),
        ("None", None),
    ],
)
def test_domain(uri, domain):
    assert maskinporten._domain(uri) == domain


def test_update_client_not_idporten(
    maskinporten_get_client_response, mock_authorizer, mock_ssm, mock_client
):
    client_id = maskinporten_get_client_response["client_id"]

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.get(f"{CLIENTS_ENDPOINT}/{client_id}", json=maskinporten_get_client_response)
        update_matcher = rm.put(f"{CLIENTS_ENDPOINT}/{client_id}")

        res = mock_client.patch(
            f"/clients/test/{client_id}",
            json={"frontchannel_logout_uri": "https://example.org/logout"},
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 400
    assert res.json()["message"] == "Only ID-porten clients can be updated"
    assert not update_matcher.called


def test_update_client_not_found(mock_authorizer, mock_ssm, mock_client):
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.get(f"{CLIENTS_ENDPOINT}/{client_id}", status_code=404)

        res = mock_client.patch(
            f"/clients/test/{client_id}",
            json={"frontchannel_logout_uri": "https://example.org/logout"},
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 404
    assert res.json()["message"] == f"No client with ID {client_id}"


def test_update_client_no_write_permission(mock_authorizer, mock_ssm, mock_client):
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"

    with requests_mock.Mocker(real_http=True) as rm:
        get_matcher = rm.get(f"{CLIENTS_ENDPOINT}/{client_id}")

        res = mock_client.patch(
            f"/clients/test/{client_id}",
            json={"frontchannel_logout_uri": "https://example.org/logout"},
            headers={"Authorization": get_mock_user("homersimpson").bearer_token},
        )

    assert res.status_code == 403
    assert not get_matcher.called


@pytest.mark.parametrize(
    "body",
    [
        # Scopes can't be changed, and Digdir has no client URIs.
        {"scopes": ["openid", "profile", "eidas"]},
        {"client_uri": "https://example.org"},
        # URI lists are changed by adding and removing, never by replacing.
        {"redirect_uris": ["https://example.org/callback"]},
        {"redirect_uris": {"added": ["https://example.org/callback"]}},
        {"redirect_uris": {"add": ["not a URI"]}},
        {"frontchannel_logout_uri": "not a URI"},
    ],
)
def test_update_client_invalid_body(mock_authorizer, mock_ssm, mock_client, body):
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"

    with requests_mock.Mocker(real_http=True) as rm:
        get_matcher = rm.get(f"{CLIENTS_ENDPOINT}/{client_id}")

        res = mock_client.patch(
            f"/clients/test/{client_id}",
            json=body,
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 400
    assert not get_matcher.called


def test_delete_client(
    maskinporten_get_client_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    mocker,
):
    env = "test"
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        audit_notify_matcher = rm.post(SLACK_WEBHOOK_URL)

        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}",
            json=maskinporten_get_client_response,
        )
        rm.get(f"{CLIENTS_ENDPOINT}/{client_id}/jwks", json={})
        rm.delete(f"{CLIENTS_ENDPOINT}/{client_id}")
        res = mock_client.post(
            f"/clients/{env}/{client_id}/delete",
            json={"aws_account": None, "aws_region": None},
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 200
    data = res.json()
    assert data["client_id"] == client_id
    assert data["deleted_ssm_params"] == []

    table = mock_dynamodb.Table("maskinporten-audit-trail")
    audit_log_entry = table.query(
        KeyConditionExpression=Key("Id").eq(
            client_resource_name(
                env,
                client_id,
            )
        )
    )["Items"][0]
    assert audit_log_entry["Action"] == "delete"
    assert audit_log_entry["User"] == "janedoe"

    client = maskinporten_get_client_response
    assert audit_notify_matcher.last_request.json() == _slack_message_payload(
        "Client deleted", client["client_name"], env, client["scopes"]
    )


def test_delete_client_no_body(mock_authorizer, mock_ssm, mock_client, mocker):
    env = "test"
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        res = mock_client.post(
            f"/clients/{env}/{client_id}/delete",
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 400


def test_delete_client_remaining_keys(
    maskinporten_get_client_response,
    maskinporten_list_client_keys_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    mocker,
):
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)

        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}",
            json=maskinporten_get_client_response,
        )
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_list_client_keys_response,
        )
        rm.delete(f"{CLIENTS_ENDPOINT}/{client_id}")
        res = mock_client.post(
            f"/clients/test/{client_id}/delete",
            json={"aws_account": None, "aws_region": None},
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 422


@patch("resources.maskinporten.ForeignAccountSecretsClient")
def test_delete_client_delete_from_ssm(
    MockForeignAccountSecretsClient,
    maskinporten_get_client_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    mocker,
):
    env = "test"
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"
    MockForeignAccountSecretsClient.return_value.delete_secrets.return_value = [
        "key.json",
        "key_id",
        "keystore",
        "key_alias",
        "key_password",
    ]

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)

        audit_notify_matcher = rm.post(SLACK_WEBHOOK_URL)
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}",
            json=maskinporten_get_client_response,
        )
        rm.get(f"{CLIENTS_ENDPOINT}/{client_id}/jwks", json={})
        rm.delete(f"{CLIENTS_ENDPOINT}/{client_id}")

        aws_account = "123456789876"
        aws_region = "eu-west-1"
        res = mock_client.post(
            f"/clients/{env}/{client_id}/delete",
            json={"aws_account": aws_account, "aws_region": aws_region},
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 200
    data = res.json()
    assert data["client_id"] == client_id
    assert set(data["deleted_ssm_params"]) == {
        "key.json",
        "key_id",
        "keystore",
        "key_alias",
        "key_password",
    }

    table = mock_dynamodb.Table("maskinporten-audit-trail")
    audit_log_entry = table.query(
        KeyConditionExpression=Key("Id").eq(
            client_resource_name(
                env,
                client_id,
            )
        )
    )["Items"][0]
    assert audit_log_entry["Action"] == "delete"
    assert audit_log_entry["User"] == "janedoe"

    client = maskinporten_get_client_response
    assert audit_notify_matcher.last_request.json() == _slack_message_payload(
        "Client deleted", client["client_name"], env, client["scopes"]
    )


def test_delete_client_auto_rotate_disabled(
    maskinporten_create_client_key_response,
    maskinporten_get_client_response,
    maskinporten_list_client_keys_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    mocker,
):
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"
    kid = maskinporten_create_client_key_response["keys"][0]["kid"]
    table = mock_dynamodb.Table("maskinporten-key-rotation")

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)

        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}",
            json=maskinporten_get_client_response,
        )
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_list_client_keys_response,
        )
        rm.post(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_create_client_key_response,
        )
        rm.delete(f"{CLIENTS_ENDPOINT}/{client_id}")
        rm.delete(f"{CLIENTS_ENDPOINT}/{client_id}/jwks")

        res = mock_client.post(
            f"/clients/test/{client_id}/keys",
            json={
                "destination_aws_account": "123456789876",
                "destination_aws_region": "eu-west-1",
                "enable_auto_rotate": True,
            },
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )
        assert res.status_code == 201

        # Key rotation got enabled
        assert "Item" in table.get_item(
            Key={"ClientId": client_id, "Env": "test"},
        )

        res = mock_client.delete(
            f"/clients/test/{client_id}/keys/{kid}",
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )
        assert res.status_code == 200

        rm.get(f"{CLIENTS_ENDPOINT}/{client_id}/jwks", json={"keys": []})

        res = mock_client.post(
            f"/clients/test/{client_id}/delete",
            json={"aws_account": None, "aws_region": None},
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )
        assert res.status_code == 200

    # Key rotation got disabled
    assert "Item" not in table.get_item(
        Key={"ClientId": client_id, "Env": "test"},
    )


@freeze_time("1970-01-01")
def test_create_client_key_to_aws(
    maskinporten_create_client_key_response,
    maskinporten_get_client_response,
    maskinporten_list_client_keys_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    mocker,
):
    mocker.spy(maskinporten.ForeignAccountSecretsClient, "_send_secret")

    env = "test"
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)

        audit_notify_matcher = rm.post(SLACK_WEBHOOK_URL)
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}",
            json=maskinporten_get_client_response,
        )
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_list_client_keys_response,
        )
        rm.post(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_create_client_key_response,
        )

        destination_aws_account = "123456789876"
        destination_aws_region = "eu-west-1"
        res = mock_client.post(
            f"/clients/{env}/{client_id}/keys",
            json={
                "destination_aws_account": destination_aws_account,
                "destination_aws_region": destination_aws_region,
                "enable_auto_rotate": False,
            },
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 201
    key = res.json()
    assert key == {
        "kid": "kid-1970-01-01-01-00-00",
        "expires": "1970-04-01T00:00:00+00:00",
        "ssm_params": [f"/okdata/maskinporten/{client_id}/key.json"],
        "keystore": None,
        "key_alias": None,
        "key_password": None,
    }

    maskinporten.ForeignAccountSecretsClient._send_secret.assert_called_once()
    assert (
        maskinporten.ForeignAccountSecretsClient._send_secret.call_args[0][1]
        == "key.json"
    )

    table = mock_dynamodb.Table("maskinporten-audit-trail")
    audit_log_entry = table.query(
        KeyConditionExpression=Key("Id").eq(
            client_resource_name(
                env,
                client_id,
            )
        )
    )["Items"][0]
    assert audit_log_entry["Action"] == "add-key"
    assert audit_log_entry["KeyId"] == key["kid"]

    client = maskinporten_get_client_response
    assert audit_notify_matcher.last_request.json() == _slack_message_payload(
        "Client key added", client["client_name"], env, client["scopes"]
    )


@freeze_time("1970-01-01")
def test_create_client_key_auto_rotate(
    maskinporten_create_client_key_response,
    maskinporten_get_client_response,
    maskinporten_list_client_keys_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    mocker,
):
    env = "test"
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)

        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}",
            json=maskinporten_get_client_response,
        )
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_list_client_keys_response,
        )
        rm.post(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_create_client_key_response,
        )
        res = mock_client.post(
            f"/clients/{env}/{client_id}/keys",
            json={
                "destination_aws_account": "123456789876",
                "destination_aws_region": "eu-west-1",
                "enable_auto_rotate": True,
                "org": "dig",
            },
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 201
    key = res.json()
    assert key == {
        "kid": "kid-1970-01-01-01-00-00",
        "expires": "1970-01-08T00:00:00+00:00",
        "ssm_params": [f"/okdata/maskinporten/{client_id}/key.json"],
        "keystore": None,
        "key_alias": None,
        "key_password": None,
    }

    assert clients_to_rotate() == [
        {
            "ClientId": client_id,
            "Org": "dig",
            "Env": "test",
            "AwsAccount": "123456789876",
            "AwsRegion": "eu-west-1",
            "LastUpdated": "1970-01-01T00:00:00+00:00",
            "ClientName": "my-team-freg-testing",
        }
    ]


@freeze_time("1970-01-01")
def test_create_client_key_return_to_client(
    maskinporten_create_client_key_response,
    maskinporten_get_client_response,
    maskinporten_list_client_keys_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    mocker,
):
    mocker.spy(maskinporten.ForeignAccountSecretsClient, "_send_secret")

    env = "test"
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)

        audit_notify_matcher = rm.post(SLACK_WEBHOOK_URL)
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}",
            json=maskinporten_get_client_response,
        )
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_list_client_keys_response,
        )
        rm.post(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_create_client_key_response,
        )
        res = mock_client.post(
            f"/clients/{env}/{client_id}/keys",
            json={},
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 201
    key = res.json()
    assert key["kid"] == "kid-1970-01-01-01-00-00"
    assert not key["ssm_params"]
    assert isinstance(key["keystore"], str)
    assert isinstance(key["key_alias"], str)
    assert isinstance(key["key_password"], str)

    maskinporten.ForeignAccountSecretsClient._send_secret.assert_not_called()

    table = mock_dynamodb.Table("maskinporten-audit-trail")
    audit_log_entry = table.query(
        KeyConditionExpression=Key("Id").eq(
            client_resource_name(
                env,
                client_id,
            )
        )
    )["Items"][0]
    assert audit_log_entry["Action"] == "add-key"
    assert audit_log_entry["KeyId"] == key["kid"]

    client = maskinporten_get_client_response
    assert audit_notify_matcher.last_request.json() == _slack_message_payload(
        "Client key added", client["client_name"], env, client["scopes"]
    )


# The client in `maskinporten_get_client_response` was created on Wednesday
# 2021-09-15 at 10:20 local time.
@pytest.mark.parametrize(
    "now,preapproved,allowed",
    [
        # In the waiting period.
        ("2021-09-15T12:00:00+02:00", False, False),
        ("2021-09-16T10:20:00+02:00", False, False),
        # In the waiting period, but pre-approved.
        ("2021-09-15T12:00:00+02:00", True, True),
        # The waiting period is over.
        ("2021-09-16T10:21:00+02:00", False, True),
    ],
)
def test_create_client_key_waiting_period(
    now,
    preapproved,
    allowed,
    maskinporten_create_client_key_response,
    maskinporten_get_client_response,
    maskinporten_list_client_keys_response,
    user_team_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    pre_approval_in_test,
):
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"

    if preapproved:
        preapprove(mock_dynamodb, maskinporten_get_client_response["scopes"])

    with freeze_time(now), requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)

        rm.post(SLACK_WEBHOOK_URL)
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}",
            json=maskinporten_get_client_response,
        )
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_list_client_keys_response,
        )
        create_key_matcher = rm.post(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_create_client_key_response,
        )
        permissions_matcher = rm.get(
            "{}/permissions/{}".format(
                OKDATA_PERMISSION_API_URL, client_resource_name("test", client_id)
            ),
            json=[{"teams": [user_team_response["name"]]}],
        )
        rm.get(
            f"{OKDATA_PERMISSION_API_URL}/teams/name/{user_team_response['name']}",
            json=user_team_response,
        )

        res = mock_client.post(
            f"/clients/test/{client_id}/keys",
            json={},
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    if allowed:
        assert res.status_code == 201
        assert create_key_matcher.called
    else:
        assert res.status_code == 409
        assert res.json()["message"] == (
            "Keys can't be created for this client until 2021-09-16 10:20, since "
            "it isn't pre-approved for its team. Contact Dataspeilet to get the "
            "team pre-approved."
        )
        assert not create_key_matcher.called

    # The team is only looked up for clients in their waiting period.
    assert permissions_matcher.called == (now < "2021-09-16T10:21")


@pytest.mark.parametrize("preapproved", [False, True])
# Half an hour after the client in `idporten_client_response` was created.
@freeze_time("2024-01-01T20:30:00+00:00")
def test_create_client_key_waiting_period_idporten(
    preapproved,
    maskinporten_create_client_key_response,
    maskinporten_list_client_keys_response,
    user_team_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    pre_approval_in_test,
):
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"
    client = idporten_client_response(client_id, "my-team-idporten-testing")

    # Being pre-approved for the client's scopes isn't enough, as ID-porten
    # clients are pre-approved as a whole.
    preapprove(mock_dynamodb, client["scopes"], idporten=preapproved)

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)

        rm.post(SLACK_WEBHOOK_URL)
        rm.get(f"{CLIENTS_ENDPOINT}/{client_id}", json=client)
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_list_client_keys_response,
        )
        create_key_matcher = rm.post(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_create_client_key_response,
        )
        rm.get(
            "{}/permissions/{}".format(
                OKDATA_PERMISSION_API_URL, client_resource_name("test", client_id)
            ),
            json=[{"teams": [user_team_response["name"]]}],
        )
        rm.get(
            f"{OKDATA_PERMISSION_API_URL}/teams/name/{user_team_response['name']}",
            json=user_team_response,
        )

        res = mock_client.post(
            f"/clients/test/{client_id}/keys",
            json={},
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == (201 if preapproved else 409)
    assert create_key_matcher.called == preapproved


def test_create_client_key_too_many_keys(
    maskinporten_get_client_response,
    maskinporten_list_client_keys_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    mocker,
):
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"

    # Fill up the key chain.
    maskinporten_list_client_keys_response["keys"] = (
        maskinporten_list_client_keys_response["keys"] * 5
    )

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}",
            json=maskinporten_get_client_response,
        )
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_list_client_keys_response,
        )

        res = mock_client.post(
            f"/clients/test/{client_id}/keys",
            json={
                "destination_aws_account": "123456789876",
                "destination_aws_region": "eu-west-1",
                "enable_auto_rotate": False,
            },
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 409
    assert (
        res.json()["message"]
        == f"Client '{client_id}' already has the maximum number of registered keys: 5"
    )


def test_create_client_key_invalid_client_id(mock_authorizer, mock_client, mock_ssm):
    res = mock_client.post(
        "/clients/test/invalid_client_id/keys",
        json={
            "destination_aws_account": "123456789876",
            "destination_aws_region": "eu-west-1",
            "enable_auto_rotate": False,
        },
        headers={"Authorization": get_mock_user("janedoe").bearer_token},
    )
    assert res.status_code == 400
    assert (
        res.json()["message"]
        == "path.client_id: Invalid client ID (String should match pattern '^[0-9a-f-]+$')"
    )


def test_create_client_key_assume_role_access_denied(
    mock_client,
    mock_ssm,
    mock_authorizer,
    raise_assume_role_access_denied,
    maskinporten_get_client_response,
    maskinporten_create_client_key_response,
    mocker,
):
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}",
            json=maskinporten_get_client_response,
        )
        rm.post(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_create_client_key_response,
        )

        destination_aws_account = "123456789876"
        destination_aws_region = "eu-west-1"

        response = mock_client.post(
            f"/clients/test/{client_id}/keys",
            json={
                "destination_aws_account": destination_aws_account,
                "destination_aws_region": destination_aws_region,
                "enable_auto_rotate": False,
            },
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert response.status_code == 422
    assert response.json() == {
        "message": "Error message from aws",
    }


def test_delete_client_key_last_remaining(
    maskinporten_get_client_response,
    maskinporten_list_client_keys_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    mocker,
):
    env = "test"
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"
    key_id = "kid-1970-01-01-01-00-00"

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)

        audit_notify_matcher = rm.post(SLACK_WEBHOOK_URL)
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}",
            json=maskinporten_get_client_response,
        )
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_list_client_keys_response,
        )
        rm.delete(f"{CLIENTS_ENDPOINT}/{client_id}/jwks")

        res = mock_client.delete(
            f"/clients/{env}/{client_id}/keys/{key_id}",
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 200

    table = mock_dynamodb.Table("maskinporten-audit-trail")
    audit_log_entry = table.query(
        KeyConditionExpression=Key("Id").eq(
            client_resource_name(
                env,
                client_id,
            )
        )
    )["Items"][0]
    assert audit_log_entry["Action"] == "remove-key"
    assert audit_log_entry["KeyId"] == key_id

    client = maskinporten_get_client_response
    assert audit_notify_matcher.last_request.json() == _slack_message_payload(
        "Client key removed", client["client_name"], env, client["scopes"]
    )


def test_delete_client_key_more_than_one_left(
    maskinporten_get_client_response,
    maskinporten_list_client_keys_response,
    maskinporten_delete_client_key_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    mocker,
):
    env = "test"
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"
    key_id = "kid-1970-01-01-01-00-00"

    # Add a second key.
    maskinporten_list_client_keys_response["keys"].append(
        {"kid": "kid-1980-01-01-12-00-00"}
    )

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)

        audit_notify_matcher = rm.post(SLACK_WEBHOOK_URL)
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}",
            json=maskinporten_get_client_response,
        )
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_list_client_keys_response,
        )
        rm.post(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_delete_client_key_response,
        )
        res = mock_client.delete(
            f"/clients/{env}/{client_id}/keys/{key_id}",
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 200

    table = mock_dynamodb.Table("maskinporten-audit-trail")
    audit_log_entry = table.query(
        KeyConditionExpression=Key("Id").eq(
            client_resource_name(
                env,
                client_id,
            )
        )
    )["Items"][0]
    assert audit_log_entry["Action"] == "remove-key"
    assert audit_log_entry["KeyId"] == key_id

    client = maskinporten_get_client_response
    assert audit_notify_matcher.last_request.json() == _slack_message_payload(
        "Client key removed", client["client_name"], env, client["scopes"]
    )


def test_delete_client_key_no_keys(
    maskinporten_get_client_response,
    maskinporten_list_client_keys_response,
    maskinporten_delete_client_key_response,
    mock_authorizer,
    mock_ssm,
    mock_client,
    mock_dynamodb,
    mocker,
):
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"
    key_id = "kid-1970-01-01-01-00-00"

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}",
            json=maskinporten_get_client_response,
        )
        rm.get(f"{CLIENTS_ENDPOINT}/{client_id}/jwks", json={})
        res = mock_client.delete(
            f"/clients/test/{client_id}/keys/{key_id}",
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert res.status_code == 404


def test_list_client_keys(
    mock_client, mock_authorizer, maskinporten_list_client_keys_response, mock_ssm
):
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_list_client_keys_response,
        )
        response = mock_client.get(
            f"/clients/test/{client_id}/keys",
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert response.status_code == 200
    assert response.json() == [
        {
            "kid": "kid-1970-01-01-01-00-00",
            "client_id": client_id,
            "expires": "2020-01-01T00:00:00+00:00",
        }
    ]


def test_list_client_keys_empty(
    mock_client, mock_authorizer, maskinporten_list_client_keys_response, mock_ssm
):
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        del maskinporten_list_client_keys_response["keys"]
        rm.get(
            f"{CLIENTS_ENDPOINT}/{client_id}/jwks",
            json=maskinporten_list_client_keys_response,
        )
        response = mock_client.get(
            f"/clients/test/{client_id}/keys",
            headers={"Authorization": get_mock_user("janedoe").bearer_token},
        )

    assert response.status_code == 200
    assert response.json() == []


def test_list_client_keys_no_permission_for_resource(
    mock_client, mock_authorizer, mock_ssm
):
    client_id = "d1427568-1eba-1bf2-59ed-1c4af065f30e"

    with requests_mock.Mocker(real_http=True) as rm:
        mock_access_token_generation_requests(rm)
        rm.get(f"{CLIENTS_ENDPOINT}/{client_id}/jwks", json={"foo": "bar"})
        response = mock_client.get(
            f"/clients/test/{client_id}/keys",
            headers={"Authorization": get_mock_user("homersimpson").bearer_token},
        )

    assert response.status_code == 403
    assert response.json()["message"] == "Forbidden"


@pytest.fixture
def raise_assume_role_access_denied(monkeypatch):
    def init(self, *args, **kwargs):
        raise maskinporten.AssumeRoleAccessDeniedError("Error message from aws")

    monkeypatch.setattr(maskinporten.ForeignAccountSecretsClient, "__init__", init)
