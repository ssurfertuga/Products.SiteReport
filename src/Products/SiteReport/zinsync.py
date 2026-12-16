"""For Products.ZInSync: what is copied between servers. Loaded only by ZInSync, so SiteReport works without it."""

from Products.ZInSync.handlers import TypeHandler

from Products.SiteReport import permissions

OF_THIS_SERVER = ("_saved", "_identity", "_form_key")          # the saved reports, and what protects the forms


class SiteReportHandler(TypeHandler):
	"""All settings are copied. The reports stay where they were made, and a new copy has none."""

	classes = ("Products.SiteReport.sitereport.SiteReport",)
	labels = {
		"title": "title", "workers": "checks at the same time", "seconds": "most seconds for a report", "keep": "minutes in memory", "most": "reports in memory", "stored": "saved reports",
		"queue": "waiting checks", "per_visitor": "checks per hour of a visitor", "per_hour": "checks per hour of all visitors", "again_after": "minutes until Check again",
		"mail_host": "MailHost", "mail_from": "sender of emails", "mails_per_visitor": "emails per hour of a visitor", "mails_per_hour": "emails per hour of all visitors",
		"refused": "refused sites", "locations": "folder of the location files", "form_method": "method for the form", "check_method": "method before a check",
		"agent_kind": "kind of user-agent", "agent_own": "own user-agent", "contact": "contact in the user-agent",
	}
	ignored = own = OF_THIS_SERVER           # "ignored" is for ZInSync before 1.0.0, which doesn't know "own"
	change_permission = permissions.SETTINGS
