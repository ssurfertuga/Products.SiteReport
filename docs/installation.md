# Installation

## What you need

- Zope 6 and Python 3.12 or newer.
- The packages `cryptography`, `dnspython` and `maxminddb`. With buildout or pip they come along; `cryptography` also needs `cffi` and `pycparser`.
- From your server to the internet: http and https (ports 80 and 443), and DNS.
- Optional: UDP port 443 to the internet, for the question whether a site answers over HTTP/3. Without it, the report still says whether the site announces HTTP/3.
- Optional: the package `reportlab` for PDF files; it needs `pillow` and `charset-normalizer`. No other connections are made.

## With buildout

	[zope]
	eggs =
		Products.SiteReport

	[versions]
	Products.SiteReport = 1.1.0

Pin the other packages too. Run buildout and restart Zope. For reports by email, use `Products.SiteReport[mail]`: it brings `Products.MailHost`. For PDF files, use
`Products.SiteReport[pdf]`: it brings `reportlab`. Both: `Products.SiteReport[mail,pdf]`.

## Add it

1. In the ZMI, open the folder of your website.
2. Choose *Site Report* in the list of things to add, and give it an id, for example `sitereport`.
3. Try it in the *Check* tab, or open the address of the object: with *Page of its own* ticked, it shows the form for your visitors.

The folder matters: permissions, and methods of your website that you name in the settings, are found from there.

## Location of the sites (optional)

With the free databases *DB-IP Lite*, a report says where a site is. They are files on your server; no address is sent to anybody.

1. Download Country, City and ASN, in the MMDB format, from <https://db-ip.com/db/lite.php>. Each of them is optional. City includes the country; ASN gives the
number and name of the network.
2. Unpack them (`gunzip`) into one folder that Zope may read, for example `var/geoip` next to your Zope instance. City needs about 120 MB.
3. Enter the folder in the settings. The page then says which files are used.

New files come out every month. Put them into the same folder; of several months the newest is used, without a restart. Copy a file under another name first
(not ending in `.mmdb`) and rename it when it is complete. Old files can be deleted.

Their licence (CC BY 4.0) asks for a link to DB-IP on pages that show the results. The pages of this product have it; in your own layout, show `credit`.

## Public lists of phishing sites (optional)

A report can say whether a site is on a public list of reported phishing sites. No list is chosen at first, because your server downloads them from others.

1. Make a folder on your server in which Zope may write, for example `var/sitereport-lists` next to your Zope instance.
2. In the settings, enter it as *Folder for the lists* and tick the lists under *Public lists*.
3. Save. The download starts at once; open the settings again after a few seconds to see the number of names and the time of each copy.

| List | What | Terms |
|---|---|---|
| [CERT Polska warning list](https://cert.pl/en/warning-list/) | about 130,000 sites that imitate others, kept by the Polish national CERT | free for any use, without warranty; don't use their name or logo misleadingly |
| [MetaMask eth-phishing-detect](https://github.com/MetaMask/eth-phishing-detect) | about 120,000 sites, mostly against users of crypto wallets | free for any use ("Don't be a dick" licence); name the source |

Read the terms yourself before you choose a list. Reports name the list and the time of the copy.

- A copy is renewed when a check needs it and it is older than an hour, and only if the list has changed. Each one takes about 3 MB.
- If a download fails, or suddenly has less than half of the names, the old copy stays. A copy older than 3 days is called old in the report. Failures are in Zope's event log.
- *More lists* takes addresses of your own (https): text files with one name per line. A hosts file (`0.0.0.0 bad.example`) works too. Single pages (`example.org/page`) are left out.
- Several Zope processes on one computer may use the same folder.

## PDF files (optional)

With the package `reportlab` (see above), finished reports have a link *Download as PDF*, on the website and in the ZMI. Settings: files per hour for one visitor (10; 0 means no link on the
website) and for all visitors together (100), and a font.

The built-in font has the letters of western European languages. Others appear without their accents, or as a question mark. For Cyrillic, Greek and more, enter the
path of a TrueType font on your server as *Font for PDF*, for example `DejaVuSans.ttf`. One font is used for the whole file.

## Behind a proxy

Visitors are told apart by their address. Behind a web server such as nginx, Zope must know the real one: set `trusted-proxy` in the Zope configuration to the
address of the proxy, and let the proxy send `X-Forwarded-For`. Otherwise all visitors count as one and share its limit.

## Several Zope processes

New reports are in the memory of the process that made them. If several processes serve the same website, a visitor may reach one that doesn't know the report.
Send each visitor to the same process (for example by address), or let one process serve the page with the report.

## Copy it to another server

With [Products.ZInSync](https://github.com/ssurfertuga/Products.ZInSync) (1.0.0 or newer) on both servers a Site Report is compared and copied like any other object: all settings,
without the saved reports and the keys of its forms. Both servers need this product. The other server also needs what the settings name: the folder with the location files, the folder for the lists, the font for
PDF files, the MailHost, and your own methods.

## Remove it

Delete the Site Report objects first, then the package. Objects that are still there when the package is gone become broken objects.
