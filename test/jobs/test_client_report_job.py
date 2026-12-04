import pytest

from jobs.client_report import ClientMissingTeamWarning, _client_teams

CLIENT = {
    "client_id": "8b1969bd-f0a7-170d-0638-a88ecedb60b3",
    "client_name": "my-client",
}


@pytest.fixture
def mock_get_resource_permissions(mocker):
    """Mock away Keycloak and the permission API.

    Return the mock standing in for `get_resource_permissions`.
    """
    mocker.patch("jobs.client_report.keycloak_client")
    mocker.patch("jobs.client_report.ServiceClient")
    mocker.patch(
        "jobs.client_report.get_team_by_name",
        side_effect=lambda team_name, auth_header: {"name": team_name},
    )
    return mocker.patch("jobs.client_report.get_resource_permissions")


def test_client_teams(mock_get_resource_permissions):
    mock_get_resource_permissions.return_value = [
        {"teams": ["team-a", "team-b"]},
        {"teams": ["team-b", "team-c"]},
        {"teams": []},
    ]

    teams = _client_teams(CLIENT, "test")

    # Each team should be listed once, even when it has several permissions.
    assert sorted(team["name"] for team in teams) == ["team-a", "team-b", "team-c"]


def test_client_teams_no_teams(mock_get_resource_permissions):
    mock_get_resource_permissions.return_value = [{"teams": []}]

    with pytest.raises(ClientMissingTeamWarning):
        _client_teams(CLIENT, "test")
