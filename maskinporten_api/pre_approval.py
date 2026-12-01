"""Pre-approval of clients, and the waiting period for those lacking it.

Each team has a list of scopes that it's pre-approved for, and may also be
pre-approved for ID-porten clients. The waiting period is meant for clients that
aren't covered by this, to give us time to react before they get keys.
"""

from datetime import date, datetime, time, timedelta
from zoneinfo import ZoneInfo

import boto3
from dateutil.easter import easter

from maskinporten_api.util import getenv
from models import ClientType, MaskinportenEnvironment


def pre_approval_env():
    """Return the Maskinporten environment where pre-approval applies.

    Raise `ValueError` if `PRE_APPROVAL_ENV` isn't a valid environment.
    """
    return MaskinportenEnvironment(getenv("PRE_APPROVAL_ENV"))


def missing_approvals(team_id, client_type, scopes):
    """Return what `team_id` isn't pre-approved for in a client.

    The client is of `client_type` and has `scopes`. An empty list means that
    the client is covered by the team's pre-approvals.

    ID-porten clients are pre-approved as a whole rather than by scope, so for
    these the missing approval is the client type itself.
    """
    dynamodb = boto3.resource("dynamodb", region_name=getenv("AWS_REGION"))
    team = (
        dynamodb.Table("maskinporten-team-scopes")
        .get_item(Key={"TeamId": team_id})
        .get("Item", {})
    )

    if client_type == ClientType.idporten:
        return [] if team.get("Idporten") else ["ID-porten"]

    approved_scopes = team.get("Scopes", [])
    return [scope for scope in scopes if scope not in approved_scopes]


def _holidays(year):
    """Return the Norwegian public holidays in `year`.

    Those that always fall on a weekend are left out, as weekends are
    non-working days anyway.
    """
    easter_sunday = easter(year)

    return {
        date(year, 1, 1),
        date(year, 5, 1),
        date(year, 5, 17),
        date(year, 12, 25),
        date(year, 12, 26),
        # Skjærtorsdag, langfredag, andre påskedag, Kristi himmelfartsdag,
        # andre pinsedag.
        *(easter_sunday + timedelta(days=n) for n in (-3, -2, 1, 39, 50)),
    }


def _is_working_day(day):
    return day.weekday() < 5 and day not in _holidays(day.year)


def keys_allowed_from(created):
    """Return when the waiting period ends for a client created at `created`.

    Only time on working days counts towards the waiting period, as it exists
    for someone to have the time to react.
    """
    tz = ZoneInfo(getenv("TIMEZONE"))
    now = created.astimezone(tz)
    remaining = timedelta(hours=int(getenv("KEY_WAITING_PERIOD_HOURS")))

    while True:
        next_day = datetime.combine(now.date() + timedelta(days=1), time.min, tz)

        if _is_working_day(now.date()):
            if now + remaining <= next_day:
                return now + remaining
            remaining -= next_day - now

        now = next_day
