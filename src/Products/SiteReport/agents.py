"""The name (User-Agent) that is sent to the checked sites.

The browsers are written as they name themselves: they send only the main version and leave out details of the system.
Update their versions with each release of this product.
"""

NEUTRAL, OWN = "neutral", "own"
CHROME, EDGE, FIREFOX, SAFARI = "160", "159", "162", "27.3"          # December 2026
LADYBIRD, LADYBIRD_CHROME = "2026.51.0", "159"          # its releases, and the Chrome they claim for compatibility (UserAgent.h in its source)
_WEBKIT = "AppleWebKit/537.36 (KHTML, like Gecko)"
_WINDOWS, _MAC = "Windows NT 10.0; Win64; x64", "Macintosh; Intel Mac OS X 10_15_7"

# key (stored in the settings: never change one) -> (label, name)
BROWSERS = {
	"chrome-windows": ("Chrome on Windows", f"Mozilla/5.0 ({_WINDOWS}) {_WEBKIT} Chrome/{CHROME}.0.0.0 Safari/537.36"),
	"chrome-mac": ("Chrome on a Mac", f"Mozilla/5.0 ({_MAC}) {_WEBKIT} Chrome/{CHROME}.0.0.0 Safari/537.36"),
	"chrome-android": ("Chrome on Android", f"Mozilla/5.0 (Linux; Android 10; K) {_WEBKIT} Chrome/{CHROME}.0.0.0 Mobile Safari/537.36"),
	"edge-windows": ("Edge on Windows", f"Mozilla/5.0 ({_WINDOWS}) {_WEBKIT} Chrome/{EDGE}.0.0.0 Safari/537.36 Edg/{EDGE}.0.0.0"),
	"firefox-windows": ("Firefox on Windows", f"Mozilla/5.0 ({_WINDOWS}; rv:{FIREFOX}.0) Gecko/20100101 Firefox/{FIREFOX}.0"),
	"firefox-linux": ("Firefox on Linux", f"Mozilla/5.0 (X11; Linux x86_64; rv:{FIREFOX}.0) Gecko/20100101 Firefox/{FIREFOX}.0"),
	"ladybird-linux": ("Ladybird on Linux", f"Mozilla/5.0 (X11; Linux x86_64) Ladybird/{LADYBIRD} {_WEBKIT} Chrome/{LADYBIRD_CHROME}.0.0.0 Safari/537.36"),
	"ladybird-mac": ("Ladybird on a Mac", f"Mozilla/5.0 ({_MAC}) Ladybird/{LADYBIRD} {_WEBKIT} Chrome/{LADYBIRD_CHROME}.0.0.0 Safari/537.36"),
	"safari-mac": ("Safari on a Mac", f"Mozilla/5.0 ({_MAC}) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{SAFARI} Safari/605.1.15"),
	"safari-iphone": ("Safari on an iPhone", f"Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{SAFARI} Mobile/15E148 Safari/604.1"),
}


def neutral(contact=""):
	"""Says what it is, without the name or version of this product."""
	return f"Mozilla/5.0 (compatible; SiteReport{f'; +{contact}' if contact else ''})"


def name(kind, own="", contact=""):
	if kind == OWN and own:
		return own
	return BROWSERS[kind][1] if kind in BROWSERS else neutral(contact)


def choices(kind, contact=""):
	"""For the settings page."""
	found = [(NEUTRAL, "Neutral", neutral(contact)), *((key, label, text) for key, (label, text) in BROWSERS.items()), (OWN, "Your own user-agent", "")]
	return [{"c_key": key, "c_label": label, "c_text": text, "c_chosen": key == kind} for key, label, text in found]
