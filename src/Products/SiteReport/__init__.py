"""Products.SiteReport: reports on any website, in the ZMI and inside your own site."""

from Products.SiteReport import permissions


def initialize(context):
	from Products.SiteReport import sitereport

	context.registerClass(
		sitereport.SiteReport,
		permission=permissions.ADD,
		constructors=(
			sitereport.manage_addSiteReportForm,
			sitereport.manage_addSiteReport,
		),
	)
