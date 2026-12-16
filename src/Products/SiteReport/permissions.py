"""Permissions of Products.SiteReport.

The names are stored in the ZODB with every site that changes their role settings: they never change once released.
"""

from AccessControl.Permission import addPermission

ADD = "Add Site Reports"
CHECK = "SiteReport: Check sites"
VIEW = "SiteReport: View reports"
SETTINGS = "SiteReport: Manage settings"

for _name in (ADD, CHECK, SETTINGS):
	addPermission(_name, ("Manager",))
addPermission(VIEW, ("Anonymous", "Manager"))
