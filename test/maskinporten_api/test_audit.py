import traceback
from datetime import datetime

import pytest
import requests
import requests_mock
from botocore.exceptions import ClientError

from maskinporten_api.audit import (
    AlertError,
    _format_time,
    _slack_message_payload,
    _unapproved_client_payload,
    alert_unapproved_client,
)

SLACK_WEBHOOK_KEY = "/dataplatform/slack/maskinporten-api-pre-approval-slack-webhook"
SLACK_WEBHOOK_URL = "http://hooks.slack.arpa/services/456"

ALERT_ARGS = (
    "My team",
    "janedoe",
    "DIG - okdata-my-team-freg-testing - prod",
    "prod",
    ["foo:bar", "foo:baz"],
    datetime.fromisoformat("2026-11-25T10:00:00+01:00"),
)


def test_alert_unapproved_client(mock_ssm):
    with requests_mock.Mocker() as rm:
        matcher = rm.post(SLACK_WEBHOOK_URL)
        alert_unapproved_client(*ALERT_ARGS)

    assert matcher.last_request.json() == _unapproved_client_payload(*ALERT_ARGS)


@pytest.mark.parametrize(
    "slack_response,reason",
    [
        ({"status_code": 500}, "500"),
        (
            {"exc": requests.ConnectTimeout(f"Timed out: {SLACK_WEBHOOK_URL}")},
            "ConnectTimeout",
        ),
    ],
)
def test_alert_unapproved_client_slack_error(mock_ssm, slack_response, reason):
    with requests_mock.Mocker() as rm:
        rm.post(SLACK_WEBHOOK_URL, **slack_response)

        with pytest.raises(AlertError) as excinfo:
            alert_unapproved_client(*ALERT_ARGS)

    assert str(excinfo.value) == f"Alert request failed ({reason})"
    # The webhook URL is a secret, so it must stay out of what gets logged.
    assert SLACK_WEBHOOK_URL not in "".join(traceback.format_exception(excinfo.value))


def test_alert_unapproved_client_no_webhook(mock_ssm):
    mock_ssm.delete_parameter(Name=SLACK_WEBHOOK_KEY)

    with requests_mock.Mocker() as rm:
        with pytest.raises(ClientError):
            alert_unapproved_client(*ALERT_ARGS)

    assert not rm.called


def test_unapproved_client_payload():
    blocks = _unapproved_client_payload(*ALERT_ARGS)["blocks"]
    header, details, missing, keys, advice = blocks

    assert header["text"]["text"] == "Ny klient uten forhåndsgodkjenning"
    assert [field["text"] for field in details["fields"]] == [
        "*Team:*\nMy team",
        "*Opprettet av:*\njanedoe",
        "*Klient:*\nDIG - okdata-my-team-freg-testing - prod",
        "*Miljø:*\nprod",
    ]
    assert missing["text"]["text"] == "*Ikke forhåndsgodkjent:*\nfoo:bar\nfoo:baz"
    assert (
        keys["text"]["text"]
        == "*Nøkler kan opprettes fra:*\nonsdag 25. november kl. 10:00"
    )
    assert advice["text"]["text"] == (
        "Hvis teamet ditt ikke har opprettet denne klienten, må dere slette den før "
        "tidspunktet ovenfor og ta kontakt med Dataspeilet. Ellers trenger dere ikke "
        "å gjøre noe."
    )


@pytest.mark.parametrize(
    "time,expected",
    [
        ("2026-11-25T10:00:00+01:00", "onsdag 25. november kl. 10:00"),
        ("2027-01-04T08:05:00+01:00", "mandag 4. januar kl. 08:05"),
        ("2027-05-16T23:59:00+02:00", "søndag 16. mai kl. 23:59"),
    ],
)
def test_format_time(time, expected):
    assert _format_time(datetime.fromisoformat(time)) == expected


def test_unapproved_client_payload_escaping():
    _, details, missing, _, _ = _unapproved_client_payload(
        "R&D",
        "janedoe",
        "Oslo kommune - <!channel> <http://example.org|testing>",
        "prod",
        ["foo:<bar>"],
        datetime.fromisoformat("2026-11-25T10:00:00+01:00"),
    )["blocks"]

    assert [field["text"] for field in details["fields"]] == [
        "*Team:*\nR&amp;D",
        "*Opprettet av:*\njanedoe",
        "*Klient:*\nOslo kommune - &lt;!channel&gt; &lt;http://example.org|testing&gt;",
        "*Miljø:*\nprod",
    ]
    assert missing["text"]["text"] == "*Ikke forhåndsgodkjent:*\nfoo:&lt;bar&gt;"


def test_unapproved_client_payload_verbatim():
    _, details, missing, _, _ = _unapproved_client_payload(*ALERT_ARGS)["blocks"]
    team, user, client, _ = details["fields"]

    # Slack makes links and mentions of plain text like "@channel" unless the
    # text object is marked as verbatim.
    for text_object in (team, user, client, missing["text"]):
        assert text_object["verbatim"] is True


def test_slack_message_payload_changes():
    args = ("Client updated", "Oslo kommune - Testing", "test", ["openid", "profile"])

    blocks = _slack_message_payload(*args)["blocks"]
    blocks_with_changes = _slack_message_payload(
        *args,
        [
            "frontchannel_logout_uri: changed from https://a.example to https://b.example",
            "redirect_uris: added https://example.org/?a=1&b=<!channel>",
        ],
    )["blocks"]

    assert blocks_with_changes[:-1] == blocks
    assert blocks_with_changes[-1] == {
        "type": "section",
        "text": {
            "type": "mrkdwn",
            "text": (
                "*Changes:*\n"
                "frontchannel_logout_uri: changed from https://a.example to https://b.example\n"
                "redirect_uris: added https://example.org/?a=1&amp;b=&lt;!channel&gt;"
            ),
            "verbatim": True,
        },
    }


def test_slack_message_payload_long_changes():
    blocks = _slack_message_payload(
        "Client updated",
        "Oslo kommune - Testing",
        "test",
        ["openid", "profile"],
        ["redirect_uris: added https://example.org/" + "a" * 5000],
    )["blocks"]
    text = blocks[-1]["text"]["text"]

    # Slack rejects the whole message if a text is longer than this.
    assert len(text) == 3000
    assert text.startswith("*Changes:*\nredirect_uris: added https://example.org/aaa")
    assert text.endswith("a…")
