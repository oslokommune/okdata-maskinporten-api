from dataclasses import dataclass
from unittest.mock import Mock

import pytest
import requests
import requests_mock

from maskinporten_api.maskinporten_client import (
    _is_client_error_response,
    EnvConfig,
    MaskinportenClient,
)
from resources.errors import DigdirClientErrorResponse, ErrorResponse

CLIENTS_ENDPOINT = EnvConfig("dig", "test").maskinporten_clients_endpoint


def test_is_client_error_response():
    @dataclass
    class MockResponse:
        status_code: int

    assert not _is_client_error_response(MockResponse(200))
    assert _is_client_error_response(MockResponse(400))
    assert _is_client_error_response(MockResponse(428))
    assert _is_client_error_response(MockResponse(499))
    assert not _is_client_error_response(MockResponse(500))


def test_slugify():
    assert MaskinportenClient._slugify("Datapatruljen") == "datapatruljen"
    assert MaskinportenClient._slugify("Min Side") == "min-side"
    assert (
        MaskinportenClient._slugify("Kjøremiljø og verktøy!!!")
        == "kjøremiljø-og-verktøy"
    )
    assert MaskinportenClient._slugify("dvd-nae-fagprosess") == "dvd-nae-fagprosess"
    assert MaskinportenClient._slugify("DVD NAE Fagprosess") == "dvd-nae-fagprosess"


def test_capitalize_first():
    assert MaskinportenClient._capitalize_first("") == ""
    assert MaskinportenClient._capitalize_first("abc") == "Abc"
    assert MaskinportenClient._capitalize_first("abc abc") == "Abc abc"
    assert MaskinportenClient._capitalize_first("Abc abc") == "Abc abc"
    assert MaskinportenClient._capitalize_first("abc Abc") == "Abc Abc"
    assert MaskinportenClient._capitalize_first("abc ABC") == "Abc ABC"


def test_make_client_name(maskinporten_client):
    assert (
        maskinporten_client.make_client_name(
            "test", "Skjemautvikling", "krr", "dvd-nae-fagprosess"
        )
        == "DIG - okdata-skjemautvikling-krr-dvd-nae-fagprosess - test"
    )
    assert (
        maskinporten_client.make_client_name(
            "test", "Skjemautvikling", "krr", "DVD NAE Fagprosess"
        )
        == "DIG - okdata-skjemautvikling-krr-dvd-nae-fagprosess - test"
    )


def test_make_idporten_client_name(maskinporten_client):
    assert (
        maskinporten_client.make_client_name(
            "prod", "Skjemautvikling", "idporten", "Dine skjemaer"
        )
        == "Oslo kommune - Dine skjemaer"
    )
    assert (
        maskinporten_client.make_client_name(
            "test", "Skjemautvikling", "idporten", "dine skjemaer"
        )
        == "Oslo kommune - Dine skjemaer - test"
    )
    assert (
        maskinporten_client.make_client_name(
            "test", "Skjemautvikling", "idporten", "Dine Skjemaer"
        )
        == "Oslo kommune - Dine Skjemaer - test"
    )


def test_make_client_description(maskinporten_client):
    assert (
        maskinporten_client._make_client_description(
            "test", "Min side", "freg", "tjenesteprofil"
        )
        == "Freg-klient for tjenesteprofil (Min side)"
    )
    assert (
        maskinporten_client._make_client_description(
            "test", "Min side", "freg", "Tjenesteprofil"
        )
        == "Freg-klient for Tjenesteprofil (Min side)"
    )


def test_make_idporten_client_description(maskinporten_client):
    assert (
        maskinporten_client._make_client_description(
            "test", "Skjemautvikling", "idporten", "Dine skjemaer"
        )
        == "DIG - okdata-skjemautvikling-idporten-dine-skjemaer - test"
    )


def test_create_maskinporten_client_error(maskinporten_client, client_error_response):
    maskinporten_client.client.get_access_token = Mock(return_value="foobar")

    with requests_mock.Mocker(real_http=True) as rm:
        rm.post(CLIENTS_ENDPOINT, status_code=400, json=client_error_response)
        with pytest.raises(DigdirClientErrorResponse) as e:
            maskinporten_client.create_maskinporten_client(
                "test",
                "team-x",
                "krr",
                "test-integration",
                ["krr:global/digitalpost.read"],
            )
            assert str(e) == "Client errors from Digdir's API:\n- error 1\n- error 2"


def test_create_idporten_client_error(maskinporten_client, client_error_response):
    maskinporten_client.client.get_access_token = Mock(return_value="foobar")

    with requests_mock.Mocker(real_http=True) as rm:
        rm.post(CLIENTS_ENDPOINT, status_code=400, json=client_error_response)
        with pytest.raises(DigdirClientErrorResponse) as e:
            maskinporten_client.create_idporten_client(
                "test",
                "team-x",
                "krr",
                "test-integration",
                "http://example.org",
                "http://example.org",
                "http://example.org",
            )
            assert str(e) == "Client errors from Digdir's API:\n- error 1\n- error 2"


def test_update_client(maskinporten_client):
    maskinporten_client.client.get_access_token = Mock(return_value="foobar")
    client = {
        "client_id": "abc123",
        "client_name": "Oslo kommune - Testing",
        "scopes": ["openid", "profile"],
        "redirect_uris": ["https://example.org/callback"],
        "client_secret": "hunter2",
        "created": "2024-01-01T20:00:00.000Z",
        "last_updated": "2024-01-01T20:00:00.000Z",
    }

    with requests_mock.Mocker() as rm:
        matcher = rm.put(f"{CLIENTS_ENDPOINT}/abc123", json={})
        maskinporten_client.update_client(
            client, {"redirect_uris": ["https://example.org/new-callback"]}
        )

    maskinporten_client.client.get_access_token.assert_called_once_with(
        ["idporten:dcr.write"]
    )
    # Everything that isn't changed must be sent back as it was, apart from the
    # timestamps and the secret.
    assert matcher.last_request.json() == {
        "client_id": "abc123",
        "client_name": "Oslo kommune - Testing",
        "scopes": ["openid", "profile"],
        "redirect_uris": ["https://example.org/new-callback"],
    }


def test_update_client_error(maskinporten_client, client_error_response):
    maskinporten_client.client.get_access_token = Mock(return_value="foobar")

    with requests_mock.Mocker() as rm:
        rm.put(
            f"{CLIENTS_ENDPOINT}/abc123", status_code=400, json=client_error_response
        )
        with pytest.raises(DigdirClientErrorResponse) as e:
            maskinporten_client.update_client({"client_id": "abc123"}, {})

    assert e.value.message == "Client errors from Digdir's API:\n- error 1\n- error 2"


@pytest.mark.parametrize(
    "exc", [requests.exceptions.ConnectTimeout, requests.exceptions.ReadTimeout]
)
def test_request_timeout_is_mapped_to_503(maskinporten_client, exc):
    maskinporten_client.client.get_access_token = Mock(return_value="foobar")

    with requests_mock.Mocker() as rm:
        rm.get(f"{CLIENTS_ENDPOINT}/abc123/jwks", exc=exc("timed out"))
        with pytest.raises(ErrorResponse) as e:
            maskinporten_client.get_client_keys("abc123")

    assert e.value.status_code == 503
    assert e.value.message == "timed out"
