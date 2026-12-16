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

- **Overview**: final address, redirects, answer, title, description, language.
- **Network**: addresses, location (only with location files), owner of the network, domain, name servers, DNSSEC, registration. The owner comes from the address registries, the registration from
the registry of the domain. Some registries publish nothing this way.
*Registered by* is the name of the holder, a person or an organisation, as the registry or the registrar publishes it. Most registrars hide it, or a privacy service stands in.
- **Servers**: what answers the visitor, and what is behind it.
- **Encryption**, **Certificate**, **Certificate chain**: whether browsers trust it and why not, TLS versions, forward secrecy, HTTP/2, redirect from http, HSTS, CAA.
- **Mail**: mail servers, SPF, DMARC, MTA-STS, DANE, TLS-RPT. DKIM can't be checked from outside.
- **Security**: security headers, cookies of the start page, unencrypted parts, security.txt.
- **Search and sharing**: what search engines, social networks and phones find.
- **Privacy and technology**: what the page loads from others, known trackers, recognised software, size.

## An IP address instead of a name

Public IPv4 and IPv6 addresses can be checked too. The report is shorter: overview, network (location, owner, the name it points back to), servers, encryption and
certificate. Mail, domain, security headers and sharing belong to a name and are left out.

Many servers show another site, or an error, when they are called by their address, and certificates are mostly made for names. So these lines are facts without a
judgement. Without a web server on ports 80 and 443, the report still shows the network.

## What it can't see

- The scripts of the page are not run. What they load or set later, for example after consent, is missing.
- Trackers and software are recognised by short lists of what is common. "None found" doesn't prove that there are none.
- Only the start page is read. Other pages can differ.
- Some sites refuse automatic visitors, or show them something else. If the answer is an error page, the page is not judged.
- The location is an estimate: the country is usually right, the city often not. Behind a service such as Cloudflare it is the location of that service.
- Times are measured once, from your server.
- It is no security test: it doesn't look for weaknesses, try passwords or guess addresses.
