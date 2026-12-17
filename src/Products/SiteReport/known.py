"""Names that phishing sites like to use, with the real domains of their owners, and how to find them in other names.

One line for each: name: domain, domain. A star before the name says that it is an ordinary word too, or very short: it then counts only as a separate part of a
domain and together with a word such as login or wallet. Whoever runs the site can change the list in the settings.
"""

import re
import unicodedata

from Products.SiteReport import net

DEFAULT = """
paypal: paypal.com, paypal.me, paypalobjects.com, paypal-corp.com
mastercard: mastercard.com, mastercard.us, mastercardservices.com
*visa: visa.com, visaeurope.com
americanexpress: americanexpress.com, aexp.com
revolut: revolut.com, revolut.me
*wise: wise.com
monzo: monzo.com
*stripe: stripe.com
klarna: klarna.com
skrill: skrill.com
payoneer: payoneer.com
westernunion: westernunion.com
moneygram: moneygram.com
hsbc: hsbc.com, hsbc.co.uk, hsbc.com.hk
barclays: barclays.com, barclays.co.uk, barclaycard.co.uk
lloydsbank: lloydsbank.com
natwest: natwest.com
*santander: santander.com, santander.co.uk, santander.pt, santander.com.br, santanderbank.com, bancosantander.es
bbva: bbva.com, bbva.es, bbva.mx
caixabank: caixabank.com, caixabank.es
bankinter: bankinter.com, bankinter.pt
millenniumbcp: millenniumbcp.pt
novobanco: novobanco.pt
activobank: activobank.pt
bancobpi: bancobpi.pt
bankofamerica: bankofamerica.com, bofa.com
wellsfargo: wellsfargo.com
citibank: citibank.com, citi.com
capitalone: capitalone.com
*chase: chase.com
deutschebank: db.com, deutsche-bank.de
commerzbank: commerzbank.de, commerzbank.com
postbank: postbank.de
postfinance: postfinance.ch
rabobank: rabobank.nl, rabobank.com
abnamro: abnamro.nl, abnamro.com
bnpparibas: bnpparibas.com, bnpparibas.fr, bnpparibas.net
societegenerale: societegenerale.com, societegenerale.fr
creditagricole: credit-agricole.fr, credit-agricole.com
labanquepostale: labanquepostale.fr, labanquepostale.com
intesasanpaolo: intesasanpaolo.com
unicredit: unicredit.it, unicredit.eu, unicreditgroup.eu
coinbase: coinbase.com
binance: binance.com, binance.us
*kraken: kraken.com
bitstamp: bitstamp.net
bitfinex: bitfinex.com
bitpanda: bitpanda.com
*gemini: gemini.com
okx: okx.com
bybit: bybit.com
kucoin: kucoin.com
bitget: bitget.com
metamask: metamask.io, metamask.com
*ledger: ledger.com, ledgerwallet.com
trezor: trezor.io
*exodus: exodus.com
*electrum: electrum.org
*phantom: phantom.com, phantom.app
trustwallet: trustwallet.com
myetherwallet: myetherwallet.com
walletconnect: walletconnect.com, walletconnect.org, walletconnect.network
uniswap: uniswap.org
pancakeswap: pancakeswap.finance
opensea: opensea.io
etherscan: etherscan.io
coinmarketcap: coinmarketcap.com
coingecko: coingecko.com
safepal: safepal.com
tangem: tangem.com
moonpay: moonpay.com
bitpay: bitpay.com
blockstream: blockstream.com
wasabiwallet: wasabiwallet.io
sparrowwallet: sparrowwallet.com
bluewallet: bluewallet.io
btcpayserver: btcpayserver.org
nowpayments: nowpayments.io
dhl: dhl.com, dhl.de
fedex: fedex.com
*ups: ups.com
usps: usps.com
*dpd: dpd.com, dpd.de, dpd.co.uk
*evri: evri.com
royalmail: royalmail.com
*correos: correos.es
*ctt: ctt.pt
*laposte: laposte.fr, laposte.net
chronopost: chronopost.fr
colissimo: colissimo.fr, colissimo.entreprise.laposte.fr
postnl: postnl.nl, postnl.com
inpost: inpost.pl, inpost.co.uk, inpost.it
amazon: amazon.com, amazon.co.uk, amazon.de, amazon.fr, amazon.es, amazon.it, amazon.nl, amazon.se, amazon.pl, amazon.ca, amazon.com.br, amazon.com.mx, amazon.com.au, amazon.com.tr, amazon.co.jp, amazon.in, amazon.ae, amazon.sg, amazonaws.com, amazon.jobs, aboutamazon.com
ebay: ebay.com, ebay.de, ebay.co.uk, ebay.fr, ebay.it, ebay.es, ebay.com.au, ebay.ca
aliexpress: aliexpress.com, aliexpress.us, aliexpress.ru
alibaba: alibaba.com, alibabacloud.com, alibabagroup.com
walmart: walmart.com, walmart.ca, walmart.com.mx
zalando: zalando.com, zalando.de
mercadolibre: mercadolibre.com, mercadolibre.com.ar, mercadolibre.com.mx, mercadolivre.com.br
wallapop: wallapop.com
vinted: vinted.com, vinted.fr, vinted.de
google: google.com, google.de, google.co.uk, google.fr, google.es, google.pt, withgoogle.com, googleapis.com, googleusercontent.com, googlesource.com
gmail: gmail.com
microsoft: microsoft.com, microsoftonline.com, live.com
*outlook: outlook.com, live.com
office365: office365.com, office.com
onedrive: onedrive.com, live.com
*apple: apple.com
icloud: icloud.com
facebook: facebook.com, facebook.net, fb.com
instagram: instagram.com
whatsapp: whatsapp.com, whatsapp.net
*telegram: telegram.org, t.me
linkedin: linkedin.com
netflix: netflix.com, netflix.net
spotify: spotify.com
dropbox: dropbox.com
docusign: docusign.com, docusign.net
protonmail: protonmail.com, proton.me
steamcommunity: steamcommunity.com
steampowered: steampowered.com
roblox: roblox.com
"""
CONTEXT = frozenset("login logon signin secure security verify verification update account accounts wallet wallets card cards bank banking pay payment payments unlock recovery recover restore confirm auth airdrop tracking parcel package delivery paket".split())
BY_LENGTH = sorted(CONTEXT, key=lambda word: (-len(word), word))          # payments before pay
AROUND = re.compile(r"amazonas|amazoni[ac]|amazone|revoluti|revolute|openseal|opensea[mr]|(?<=[a-z0-9])(?:icloud|inpost)")          # other words that contain a name
OTHER_WORDS = frozenset(          # words and other companies that only look like a name
	"revolt revolts goggle goggles facebooks tresor tresors googol tandem tanger postal postel postl postrank ipost skill skills klara deutschebahn commercebank allenpress bancobpm citicbank ilpost amaron ntt-west nttwest".split()
)
PUBLIC_PARTS = frozenset("co com net org gov edu ac gob gouv or ne go".split())          # example.co.uk
DIGITS = (str.maketrans("0134578", "oleastb"), str.maketrans("0134578", "oieastb"))
SHORT = 6                    # shorter names only count as a separate part
LONG = 10                    # from here on, two letters may differ
SIMILAR = dict(zip(          # letters of other scripts that look like plain ones
	"авгԁеёһіїјкӏмнопрѕтԛуԝхѵьαβεηικνορτυχωɑɡıոս",
	"abrdeehiijklmhonpstqywxvbabenikvoptuxwagınu".replace("ı", "i"),
	strict=True,
))


class Known:
	def __init__(self, name, word, domains):
		self.name, self.word, self.domains = name, word, domains


def parse(text):
	"""The list as [Known]; ValueError names the first wrong line."""
	result = []
	for line in text.splitlines():
		line = line.strip()
		if not line:
			continue
		name, colon, domains = line.partition(":")
		word, name = name.strip().startswith("*"), name.strip().lstrip("*").strip().lower()
		if not re.fullmatch(r"[a-z0-9]{3,30}", name):
			raise ValueError(f"known name {net.clean(line, 80)}: a name has 3 to 30 letters and digits, without signs and accents")
		try:
			found = tuple(net.check_host(d.strip()) for d in domains.split(",") if d.strip())
		except net.SiteError as exc:
			raise ValueError(f"known name {name}: {exc}") from None
		if not colon or not found:
			raise ValueError(f"known name {name}: add a colon and the real domains")
		result.append(Known(name, word, found))
	return result


def inside(host, domains):
	return any(host == d or host.endswith("." + d) for d in domains)


def plain(label):
	"""A label in plain letters: accents and letters of other scripts that look the same are replaced. (text, whether letters of other scripts were in it)."""
	if label.startswith("xn--"):
		try:
			label = label.encode("ascii").decode("idna")
		except UnicodeError:
			pass
	label = label.lower()
	foreign = any(ch in SIMILAR for ch in label)
	text = "".join(SIMILAR.get(ch, ch) for ch in label)
	text = "".join(ch for ch in unicodedata.normalize("NFKD", text) if not unicodedata.combining(ch))
	return text.translate(str.maketrans({"ø": "o", "ł": "l", "đ": "d", "ß": "s"})), foreign


def imitates(host):
	"""Whether a name is written with letters of another script so that it looks like plain ones."""
	labels = host.split(".")
	return not labels[-1].startswith("xn--") and any(foreign and text.isascii() for text, foreign in map(plain, labels[:-1]))


def distance(one, two, most):
	"""How many letters are different, missing, added or exchanged with their neighbour; most + 1 when there are more."""
	if abs(len(one) - len(two)) > most:
		return most + 1
	before, last = None, list(range(len(two) + 1))
	for i, a in enumerate(one, 1):
		row = [i]
		for j, b in enumerate(two, 1):
			row.append(min(last[j] + 1, row[-1] + 1, last[j - 1] + (a != b)))
			if i > 1 and j > 1 and a == two[j - 2] and one[i - 2] == b:
				row[-1] = min(row[-1], before[j - 2] + 1)
		if min(row) > most:
			return most + 1
		before, last = last, row
	return last[-1]


def _split(token):
	"""A token without a word of CONTEXT at its beginning or end: (rest, whether there was one)."""
	for word in BY_LENGTH:
		if len(token) > len(word) + 2:
			if token.startswith(word):
				return token[len(word):], True
			if token.endswith(word):
				return token[:-len(word)], True
	return token, False


def _alike(text):
	"""Without signs, and with one letter for i and l, which look the same in many fonts."""
	return text.replace("-", "").replace("_", "").replace("i", "l")


CONTAINS, LOOKS = "contains", "looks like"


def _in_label(label, names, context):
	text, _foreign = plain(label)
	tokens = [t for t in re.split(r"[-_]", text) if t]
	whole = AROUND.sub("", text).replace("-", "").replace("_", "")
	written = [changed for word in [*tokens, whole] for changed in (*(word.translate(t) for t in DIGITS), word.replace("rn", "m").replace("vv", "w"))]
	variants = {_alike(AROUND.sub("", word)) for word in written}
	parts = [_split(t) for t in tokens]
	close = {t for t in [*tokens, whole, *(rest for rest, _found in parts)] if len(t) >= SHORT - 1 and t not in OTHER_WORDS}
	found = []
	for known in names:
		name = known.name
		if known.word or len(name) < SHORT:
			together = any(rest == name and cut for rest, cut in parts)
			if together or name in tokens and (context or not known.word):
				found.append((known, CONTAINS))
		elif name in whole:
			found.append((known, CONTAINS if name in label.replace("-", "") else LOOKS))
		elif any(v.startswith(_alike(name)) for v in variants):
			found.append((known, LOOKS))
		else:
			most = 2 if len(name) >= LONG else 1
			if any(t[0] == name[0] and t[-1] == name[-1] and distance(t, name, most) <= most for t in close):
				found.append((known, LOOKS))
	return found


class Match:
	"""known: whose name it is; how: CONTAINS or LOOKS; below: it is not in the domain itself but in a name below it."""

	def __init__(self, known, how, below):
		self.known, self.how, self.below = known, how, below


def find(host, domain, names):
	"""The Match of a host with the list, the longest name first; None without one, or when the host belongs to somebody on the list."""
	if any(inside(host, known.domains) for known in names):
		return None
	labels = host.split(".")[:-1]
	if len(labels) > 1 and labels[-1] in PUBLIC_PARTS and len(host.rsplit(".", 1)[-1]) == 2:
		labels.pop()
	own = len(labels) - max(0, host.count(".") - domain.count("."))          # so many of the last labels belong to the domain
	context = bool(CONTEXT & {t for label in labels for t in label.split("-")})
	matches = []
	for number, label in enumerate(labels):
		matches += [Match(known, how, number < len(labels) - max(1, own)) for known, how in _in_label(label, names, context)]
	return max(matches, key=lambda m: (not m.below, m.how == CONTAINS, len(m.known.name)), default=None)
