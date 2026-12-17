"""The building blocks of a report. A row holds only text; a section holds rows."""

import datetime

GOOD, IMPROVE, PROBLEM, INFO = "good", "improve", "problem", "info"


def row(name, value, rating=INFO, advice="", certainty="", source=""):
	return {"name": name, "value": str(value), "rating": rating, "advice": advice, "certainty": certainty, "source": source}


def section(name, title, rows):
	return {"id": name, "title": title, "rows": rows}


def settled(step):
	"""(value, "") of a step, or (None, why it is unknown)."""
	from Products.SiteReport.net import SiteError

	try:
		return step.result(), ""
	except SiteError as exc:
		return None, str(exc)


NOT_CHECKED = "could not be checked"


def unknown(name, why):
	return row(name, NOT_CHECKED, INFO, "", "", why)


def days(number):
	return "1 day" if int(number) == 1 else f"{int(number)} days"


def days_until(date):
	return (date - datetime.datetime.now(datetime.UTC)).total_seconds() / 86400


def listed(items, most=12):
	"""Some items as text, with the number of the others."""
	items = list(items)
	return ", ".join(items[:most]) + (f" and {len(items) - most} more" if len(items) > most else "")
