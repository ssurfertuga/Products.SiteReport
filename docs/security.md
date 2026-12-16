# Security and privacy

## Visitors decide which site your server connects to

That is the purpose of this product, and the reason for these limits:

- Only http on port 80 and https on port 443.
- Only public addresses, typed as a name or as an IP address. Private, local and reserved networks are refused, and a name that leads to one of them too, also after a redirect.
The connection goes to exactly the address that was checked.
- Only the start page and files with fixed names are read. Path and query of the entered address are ignored.
- A check starts only when the form is sent (POST), never by a link alone. The page of an emailed link whose report is gone sends the form by a script.
- At most 4 connections at once to the checked site, 1 MB for each answer, and a time limit for each report.
- Limits for each visitor, for all visitors together, and for waiting checks. The same site is not checked again for an hour; with the button *Check again* visitors can ask for it 5 minutes after the last check (setting *Check again after*; 0 switches it off).
- No cookies or passwords are sent.

**If a server of yours has a public address but should not be reached this way**, add it to *Refused sites*, or close it in your firewall. The product can't know it.
*Refused sites* takes domains (with all names below them), IP addresses and networks. They also count after a redirect. Networks and addresses also count for names that
lead to them. The addresses of a refused domain itself are refused too when somebody types them; for names below it, add their addresses.

## Emails to others

If you switch on *Reports by email*, visitors can send a report to any address. So that nobody uses this for unwanted mail:

- It works only by sending the form (POST), after your *Question before a check*. **Use a captcha there.**
- The text comes from the product and the report, never from the visitor. But a complete report contains texts of the checked site, such as its title.
- Limits for each visitor, for each recipient and for all visitors together. The email says that somebody entered the address on your website.
- The link uses the host name of the request. Let your web server pass on only the names of your own websites.

## What is stored

- Reports, in memory and later in the ZODB, with the headers and DNS records for the ZMI. Values of cookies are left out, and the raw values of a report are limited.
- The number of reports is limited, so that visitors can't fill the database.
- Email addresses are not stored; for the limit of each recipient only a keyed hash stays in memory, for an hour. A mail queue and the log of your mail server can contain them.
- Addresses of visitors only in memory, for an hour, to count their checks. Who started a check is not stored.

Whoever has the address of a report can read it; the address contains a random key. Reports tell search engines not to list them.

**Reports can contain a person's name.** *Registered by* shows the holder of a domain when the registrar publishes it; no address, telephone number or mail address is read.
Your visitors can see it, and it is stored with the report. Check whether the privacy law that applies to you allows that.

## Who learns about a check

The checked site, your name servers, the registry of the domain and of its address (through IANA's directory), the registrar of the domain, and Team Cymru (the network's address, through DNS; not for addresses in the
ASN location file). Locations are looked up in files on your server.
Nothing is sent to the author of this product.

## Text from other sites

Everything in a report is plain text and is quoted on the pages of this product. In your own DTML use `html_quote`.
The only HTML that is not quoted is that of your own method *Addition to the form*.

## Permissions

| Permission | Allows | Default |
|---|---|---|
| SiteReport: Check sites | checks and reports in the ZMI, without the limits for visitors | Manager |
| SiteReport: View reports | form, reports and style sheet on the website | everyone |
| SiteReport: Manage settings | settings and limits | Manager |

To use it only in the ZMI, take *SiteReport: View reports* away from Anonymous.
