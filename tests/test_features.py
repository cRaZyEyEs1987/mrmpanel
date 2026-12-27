from datetime import datetime

import pytest

from app.services import cron, sites


@pytest.mark.parametrize("schedule,when,due", [
    ("*/5 * * * *", datetime(2026, 1, 1, 10, 15), True),
    ("*/5 * * * *", datetime(2026, 1, 1, 10, 16), False),
    ("30 2 * * *", datetime(2026, 1, 1, 2, 30), True),
    ("0 9 * * 1-5", datetime(2026, 1, 3, 9, 0), False),  # Saturday
    ("0 0 * * 7", datetime(2026, 1, 4, 0, 0), True),  # Sunday
    ("0 0 1 * 1", datetime(2026, 1, 5, 0, 0), True),  # either day field
])
def test_schedule(schedule, when, due):
    assert cron.is_due(schedule, when) is due


@pytest.mark.parametrize("schedule", ["* * * *", "61 * * * *", "*/0 * * * *", "a * * * *", ""])
def test_bad_schedule(schedule):
    with pytest.raises(ValueError):
        cron.parse_schedule(schedule)


def test_env_vars():
    assert sites.parse_env_vars("# x\nA=1\n\nB=a=b") == {"A": "1", "B": "a=b"}
    for bad in ("1A=2", "NOVALUE", "APPLICATION_UID=0"):
        with pytest.raises(ValueError):
            sites.parse_env_vars(bad)
