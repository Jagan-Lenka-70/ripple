"""Reports read from the group data warehouse through the shared `corelib` package (not in this repository)."""

from corelib import warehouse


def branch_totals(branch):
    return warehouse.pull("SELECT day, sum(amount) FROM postings WHERE branch = '" + branch + "' GROUP BY day")


def daily_volume(day):
    return warehouse.pull("SELECT count(*) FROM postings WHERE day = :day", {"day": day})
