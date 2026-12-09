import logging
from datetime import datetime, timezone

import boto3
import requests
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError
from okdata.aws.ssm import get_secret

from maskinporten_api.db_util import query_all
from maskinporten_api.permissions import client_resource_name

log = logging.getLogger()


_TABLE_NAME = "maskinporten-audit-trail"

_SLACK_TEXT_MAX_LENGTH = 3000

_WEEKDAYS = ["mandag", "tirsdag", "onsdag", "torsdag", "fredag", "lørdag", "søndag"]
_MONTHS = [
    "januar",
    "februar",
    "mars",
    "april",
    "mai",
    "juni",
    "juli",
    "august",
    "september",
    "oktober",
    "november",
    "desember",
]


class AlertError(Exception):
    """Raised when an alert can't be delivered."""


def audit_log(item_id, action, user, scopes=None, key_id=None, changes=None):
    """Add a log entry to the API's audit trail."""

    dynamodb = boto3.resource("dynamodb", region_name="eu-west-1")
    table = dynamodb.Table(_TABLE_NAME)

    try:
        db_response = table.put_item(
            Item={
                "Id": item_id,
                "Timestamp": datetime.now(timezone.utc).isoformat(),
                "Action": action,
                "User": user,
                **({"Scopes": ",".join(scopes)} if scopes else {}),
                **({"KeyId": key_id} if key_id else {}),
                **({"Changes": changes} if changes else {}),
            }
        )
    except ClientError as e:
        error_code = e.response["Error"]["Code"]
        msg = e.response["Error"]["Message"]
        log.error(f"Error creating audit log ({error_code}): {msg}")
        return None

    status_code = db_response["ResponseMetadata"]["HTTPStatusCode"]
    if status_code != 200:
        log.error(f"Error creating audit log ({status_code}): {db_response}")
        return None

    return db_response


def audit_notify(header, client_name, env, scopes, changes=None):
    try:
        notify_endpoint = get_secret(
            "/dataplatform/slack/maskinporten-api-slack-webhook"
        )
    except ClientError as e:
        if e.response["Error"]["Code"] == "AccessDeniedException":
            log.warning("No notify endpoint configured")
            return
        raise

    try:
        response = requests.post(
            notify_endpoint,
            json=_slack_message_payload(header, client_name, env, scopes, changes),
            timeout=(3.05, 15),
        )
        response.raise_for_status()
    except requests.RequestException as e:
        status_code = getattr(e.response, "status_code", None)
        log.error(
            "Notification request failed{}".format(
                f" ({status_code})" if status_code else ""
            )
        )


def alert_unapproved_client(
    team_name, user, client_name, env, missing, keys_allowed_from
):
    """Alert about a client that is about to be created without pre-approval.

    Raise `AlertError` if Slack can't be reached or doesn't accept the alert.
    """
    webhook_url = get_secret(
        "/dataplatform/slack/maskinporten-api-pre-approval-slack-webhook"
    )

    try:
        response = requests.post(
            webhook_url,
            json=_unapproved_client_payload(
                team_name, user, client_name, env, missing, keys_allowed_from
            ),
            timeout=(3.05, 15),
        )
        response.raise_for_status()
    except requests.RequestException as e:
        # The messages of these exceptions contain the webhook URL, which is a
        # secret, so they're replaced by one that is safe to log.
        reason = getattr(e.response, "status_code", None) or type(e).__name__
        raise AlertError(f"Alert request failed ({reason})") from None


def _escape(text):
    """Return `text` with Slack's control characters escaped."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _verbatim(text):
    """Return a Slack text object where `text` isn't given links or mentions.

    Slack otherwise makes links of URLs and channel names, and notifies on
    mentions like "@channel", even when `text` is escaped. Text given by users
    should therefore be both escaped and passed through here.
    """
    return {"type": "mrkdwn", "text": text, "verbatim": True}


def _format_time(time):
    """Return `time` written out in Norwegian."""
    return "{} {}. {} kl. {:%H:%M}".format(
        _WEEKDAYS[time.weekday()], time.day, _MONTHS[time.month - 1], time
    )


def _unapproved_client_payload(
    team_name, user, client_name, env, missing, keys_allowed_from
):
    team_name, user, client_name = map(_escape, (team_name, user, client_name))
    missing = map(_escape, missing)

    return {
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": "Ny klient uten forhåndsgodkjenning",
                },
            },
            {
                "type": "section",
                "fields": [
                    _verbatim(f"*Team:*\n{team_name}"),
                    _verbatim(f"*Opprettet av:*\n{user}"),
                    _verbatim(f"*Klient:*\n{client_name}"),
                    {"type": "mrkdwn", "text": f"*Miljø:*\n{env}"},
                ],
            },
            {
                "type": "section",
                "text": _verbatim(
                    "*Ikke forhåndsgodkjent:*\n{}".format("\n".join(missing))
                ),
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "*Nøkler kan opprettes fra:*\n{}".format(
                        _format_time(keys_allowed_from)
                    ),
                },
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": (
                        "Hvis teamet ditt ikke har opprettet denne klienten, "
                        "må dere slette den før tidspunktet ovenfor og ta "
                        "kontakt med Dataspeilet. Ellers trenger dere ikke å "
                        "gjøre noe."
                    ),
                },
            },
        ]
    }


def _changes_block(changes):
    """Return a Slack block listing `changes`."""
    text = "*Changes:*\n{}".format("\n".join(map(_escape, changes)))

    if len(text) > _SLACK_TEXT_MAX_LENGTH:
        text = text[: _SLACK_TEXT_MAX_LENGTH - 1] + "…"

    return {"type": "section", "text": _verbatim(text)}


def _slack_message_payload(header, client_name, env, scopes, changes=None):
    line_separated_scopes = "\n".join(scopes)
    return {
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": header,
                },
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Client:*\n{client_name}"},
                    {"type": "mrkdwn", "text": f"*Environment:*\n{env}"},
                ],
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Scopes:*\n{line_separated_scopes}",
                },
            },
            *([_changes_block(changes)] if changes else []),
        ]
    }


def audit_log_for_client(env, client_id):
    dynamodb = boto3.resource("dynamodb", region_name="eu-west-1")

    return query_all(
        dynamodb.Table(_TABLE_NAME),
        KeyConditionExpression=Key("Id").eq(
            client_resource_name(env, client_id),
        ),
    )
