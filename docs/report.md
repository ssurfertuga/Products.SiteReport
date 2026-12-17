# What the report says

## Ratings

| Rating | Means |
|---|---|
| good | nothing to do |
| improve | works, but could be better |
| problem | something is broken, unsafe, or keeps visitors out |
| info | a fact without a judgement |

There is no overall score on purpose: a number would hide what matters.

## Certainty

In *Servers*, each line says how sure it is: **stated** (the server says so itself), **likely** (typical signs), **hidden** (nothing in the answer tells).
A proxy can hide or change all of it.

## The parts

- **Warning signs**: what can speak against a site, see below.
- **The link**: only after *Where does this link lead?*, see below.
- **Changes since ...**: what is different from the last report of the same site, see below.
- **Overview**: final address, redirects, answer, title, description, language.
- **Network**: addresses, location (only with location files), owner of the network, domain, name servers, DNSSEC, registration. The owner comes from the address registries, the registration from
the registry of the domain. Some registries publish nothing this way.
*Registered by* is the name of the holder, a person or an organisation, as the registry or the registrar publishes it. Most registrars hide it, or a privacy service stands in.
- **Servers**: what answers the visitor, and what is behind it.
- **Encryption**, **Certificate**, **Certificate chain**: whether browsers trust it and why not, TLS versions, forward secrecy, post-quantum key exchange, HTTP/2, redirect from http, HSTS, CAA.
- **Mail**: mail servers, SPF, DMARC, MTA-STS, DANE, TLS-RPT. DKIM can't be checked from outside.
- **Security**: security headers, cookies of the start page, unencrypted parts, security.txt.
- **Search and sharing**: what search engines, social networks and phones find.
- **Privacy and technology**: what the page loads from others, known trackers, recognised software, size, HTTP/3.

## Is this a phishing site?

**Warning signs** is the first part of a report. It says **"This is probably a phishing site"**, as a problem, in two cases:

1. The domain contains the name of a known company or product, or one that looks like it, isn't one of the owner's domains, **and** was registered less than 90 days ago.
2. The site is on a [public list](https://github.com/ssurfertuga/Products.SiteReport/blob/main/docs/installation.md#public-lists-of-phishing-sites-optional) you have chosen in the settings.

The reasons are always below it. Other signs are shown too, but are never enough: a new domain, letters of another script that look like plain ones, a link that leads to another site, a form that sends
passwords or card numbers to another site, no encryption or a certificate browsers don't trust. Together with the notice: no mail servers, and a site that refuses automatic checks.

- **It can be wrong**, in both directions. "None found" doesn't prove that a site is honest: many false sites use a name that isn't known here, or a domain that is old enough.
- Where the registry doesn't publish the date of the registration, only the list can lead to the notice. The same goes for sites on shared services (`name.example-hosting.com`): their domain is old.
- A known name in a domain that is older than two years gives no sign, because it mostly belongs to a partner, a fan or the owner in another country.
- Words such as "bitcoin" or "crypto" are no names and count for nothing.
- "Good" in the other parts is about the technology. False sites often have good encryption.

**Known names** come as a list of about 120 banks, payment services, crypto exchanges and wallets, parcel services, shops and mail services. You can change it in the settings: one per line,
the name, a colon and the real domains.

	paypal: paypal.com, paypal.me
	*visa: visa.com

A star marks a name that is an ordinary word too. It counts only as a separate part of the domain, together with a word such as login, wallet or account: `visa-login.example`, but not
`visa-consulting.example` or `visaginas.example`. If you don't change the list, new versions of this product bring theirs.

If an honest site gets the notice, enter its domain in *Exempted sites*. It then gets no warning signs at all.

## Where does this link lead?

When somebody enters more than the name of a site, for example a short link, the report is about the start page of that site, and says so. The button *Where does this link lead?* opens the link,
follows its redirects (at most 6, in at most 10 seconds) and makes a report on the last site. *The link* shows the names of all sites on the way.

- **Your server opens the link, not your browser.** But its sender can see that it was opened, and opening can trigger something: end a subscription, confirm an address, use up a link that works once.
- Only the names of the sites are shown and stored, never the rest of an address: it can contain private codes.
- Scripts are not run. If the last page sends visitors on by a script or by itself, the report says so and stops there.
- The administrator can switch the button off for visitors, with the setting *Follow links*.
- The report is about the start page of the last site. Only the form for passwords on the opened page itself is looked at, for the warning signs.

## What has changed?

If there is an earlier report of the same site, in memory or in the object, a new one shows what is different, with the earlier value. What changes by itself is not compared: addresses, times, sizes,
days that are left. Lines that could not be checked in one of the two reports are left out, and so are reports of an older version of this product whose wording was different.

## Post-quantum key exchange

A future quantum computer could read traffic that somebody records today. A newer key exchange (X25519MLKEM768) protects against that; current browsers use it when the server offers it.
*Not offered* is a fact, not a fault. Web servers with OpenSSL 3.5 or newer mostly offer it without a setting.

## HTTP/3

Browsers learn about HTTP/3 from the header `Alt-Svc` or from a DNS record of the type HTTPS. The report says which of them announces it, and sends one question to UDP port 443 of the site, where
HTTP/3 runs. An answer proves that the server speaks QUIC, the base of HTTP/3; a complete request is not made. No answer can also come from a firewall, at the site or at your own server.

## Sites that refuse automatic checks

Some sites answer programs with an error or a challenge (403, 429). The report then says "could not be checked" with the reason, instead of judging the error page. "None" for a file, such as
robots.txt, means that the server says it doesn't exist (404 or 410). This product doesn't try to get around such a block. If it is your own site, let the address of the server with
SiteReport through in your protection.

## An IP address instead of a name

Public IPv4 and IPv6 addresses can be checked too. The report is shorter: overview, network (location, owner, the name it points back to), servers, encryption and
certificate. Mail, domain, security headers and sharing belong to a name and are left out.

Many servers show another site, or an error, when they are called by their address, and certificates are mostly made for names. So these lines are facts without a
judgement. Without a web server on ports 80 and 443, the report still shows the network.

## What it can't see

- The scripts of the page are not run. What they load or set later, for example after consent, is missing.
- Trackers and software are recognised by short lists of what is common. "None found" doesn't prove that there are none.
- Only the start page is read, also when you enter the address of another page. Other pages can differ.
- Some sites show automatic visitors something else than people.
- The location is an estimate: the country is usually right, the city often not. Behind a service such as Cloudflare it is the location of that service.
- Times are measured once, from your server.
- It is no security test: it doesn't look for weaknesses, try passwords or guess addresses.
