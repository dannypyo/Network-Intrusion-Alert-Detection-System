"""Failed-login rules: brute force (one account guessed many times) and
password spraying (many accounts tried once or twice each)."""

from datetime import datetime, timedelta, timezone

from app.db import connect
from tests.helpers import valid_report

START = datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc)
SPRAY_USERS = ["admin", "jsmith", "mlee", "agarcia", "bwilson", "kchen", "dpatel", "support"]


def logins(ip, *usernames):
    """One failed login per username, all from the same IP."""
    return [{"user": user, "source_ip": ip, "time": "2026-11-27T12:00:00Z"} for user in usernames]


def post(client, auth, failed_logins, seconds=0):
    """Send a report with these failed logins, timestamped `seconds` after START.

    The engine measures its 60 s window from the report's timestamp, so tests can
    move through time without waiting.
    """
    report = valid_report()
    report["timestamp"] = (START + timedelta(seconds=seconds)).isoformat()
    report["failed_logins"] = failed_logins
    report["services"] = []  # no service alerts in these tests
    response = client.post("/report", json=report, headers=auth)
    assert response.status_code == 200, response.text


def alerts(settings):
    conn = connect(settings.db_path)
    try:
        return {row["key"]: row["message"] for row in conn.execute("SELECT key, message FROM alerts")}
    finally:
        conn.close()


def test_spray_raises_only_password_spray(client, auth, settings):
    post(client, auth, logins("10.0.0.77", *SPRAY_USERS))

    found = alerts(settings)
    assert set(found) == {"PASSWORD_SPRAY:agent-web-01:10.0.0.77"}
    assert "8 different usernames" in found["PASSWORD_SPRAY:agent-web-01:10.0.0.77"]


def test_brute_force_raises_only_brute_force(client, auth, settings):
    post(client, auth, logins("10.0.0.66", *["admin"] * 6))

    found = alerts(settings)
    assert set(found) == {"BRUTE_FORCE_LOGIN:agent-web-01:10.0.0.66"}
    assert "'admin'" in found["BRUTE_FORCE_LOGIN:agent-web-01:10.0.0.66"]


def test_four_usernames_is_below_the_spray_threshold(client, auth, settings):
    post(client, auth, logins("10.0.0.77", *SPRAY_USERS[:4]))

    assert alerts(settings) == {}


def test_five_usernames_is_a_spray(client, auth, settings):
    post(client, auth, logins("10.0.0.77", *SPRAY_USERS[:5]))

    assert set(alerts(settings)) == {"PASSWORD_SPRAY:agent-web-01:10.0.0.77"}


def test_one_ip_doing_both(client, auth, settings):
    post(client, auth, logins("10.0.0.9", *["admin"] * 6, "jsmith", "mlee", "agarcia", "bwilson"))

    assert set(alerts(settings)) == {"BRUTE_FORCE_LOGIN:agent-web-01:10.0.0.9",
                                     "PASSWORD_SPRAY:agent-web-01:10.0.0.9"}


def test_two_attackers_in_one_report(client, auth, settings):
    post(client, auth, logins("10.0.0.66", *["admin"] * 6) + logins("10.0.0.77", *SPRAY_USERS))

    assert set(alerts(settings)) == {"BRUTE_FORCE_LOGIN:agent-web-01:10.0.0.66",
                                     "PASSWORD_SPRAY:agent-web-01:10.0.0.77"}


def test_spray_within_the_window(client, auth, settings):
    post(client, auth, logins("10.0.0.77", *SPRAY_USERS[:4]), seconds=0)
    post(client, auth, logins("10.0.0.77", *SPRAY_USERS[4:]), seconds=30)

    assert set(alerts(settings)) == {"PASSWORD_SPRAY:agent-web-01:10.0.0.77"}


def test_spray_spread_past_the_window(client, auth, settings):
    post(client, auth, logins("10.0.0.77", *SPRAY_USERS[:4]), seconds=0)
    post(client, auth, logins("10.0.0.77", *SPRAY_USERS[4:]), seconds=70)  # the first 4 are now too old

    assert alerts(settings) == {}


def test_keys_never_contain_usernames(client, auth, settings):
    hostile = ["evil:user", "<script>", "a b c", "admin", "root"]
    post(client, auth, logins("10.0.0.77", *hostile) + logins("10.0.0.66", *["evil:user"] * 6))

    keys = set(alerts(settings))
    assert keys == {"PASSWORD_SPRAY:agent-web-01:10.0.0.77", "BRUTE_FORCE_LOGIN:agent-web-01:10.0.0.66"}
    assert not any(name in key for key in keys for name in hostile)
