# On your website

The examples use an object with the id `sitereport`.

## A page of its own

With the setting *Page of its own*, the address of the object shows a complete page with the form and the report: `https://example.org/sitereport`. You need no DTML. The heading is
the title of the object, the colours are dark or light as the visitor's browser prefers, and everything below works there too: the question before a check, emails, links and PDF files.

The setting is on when you add an object, unless you remove the tick, and off in objects from before 1.1.0. Switched off, the address works as for any other object without a page.
Only those with the permission *SiteReport: View reports* see the page. For your own design, switch it off and use the line below.

## One line

	<dtml-var expr="sitereport.report_html(REQUEST)">

This shows the form. After a check it shows the progress, then the report. The page reloads by itself until the report is complete; no JavaScript is needed.
Other values in the address of the page, such as a language, are kept.

## Looks

The HTML comes without styles. An optional style sheet takes over the colours and fonts of your website. Put this into the head of the page:

	<link rel="stylesheet" href="<dtml-var expr="sitereport.absolute_url_path()" html_quote>/sitereport_css">

Or write your own for these classes:

| Class | Is |
|---|---|
| `sitereport-form`, `sitereport-error` | the form and its message |
| `sitereport` | the whole report |
| `sitereport-note` | "the check is running" and similar |
| `sitereport-part` | the note that only the site of a link was checked, with the button *Where does this link lead?* |
| `sitereport-topdf` | the link *Download as PDF* |
| `sitereport-time`, `sitereport-summary`, `sitereport-contents` | time, numbers, links to the parts |
| `sitereport-again`, `sitereport-wait` | the button *Check again*, and from when it is possible |
| `sitereport-tomail`, `sitereport-sent` | the link *Send by email*, and the message afterwards |
| `sitereport-mail`, `sitereport-back` | the form for an email (also `sitereport-form`), and its link back |
| `sitereport-first` | the problems, at the top |
| `sitereport-section` | one part; its id is `sitereport-` and the name of the part |
| `sitereport-row` with `sitereport-good`, `-improve`, `-problem` or `-info` | one line |
| `sitereport-credit` | the link to the source of the locations |
| `sitereport-rating`, `-value`, `-certainty`, `-source`, `-advice` | the parts of a line |

## Checking a site again

For some time (*Minutes in memory*, 60) whoever asks for the same site gets the report that is there. A finished report has a button *Check again*
for a new check, for example for the owner who has just changed something. The setting *Check again after* is the number of minutes since the last check of that
site, whoever asked for it: 5 by default, and 0 means no button. Until then the button is there but can't be pressed. A new check gets its own report, and the
earlier one keeps its address. Your question before a check is asked and the limits for visitors count.

The button belongs to the form, by the form's id `sitereport-form`: form and report must be on the same page, the form first. While it can't be pressed, its
attribute `data-wait` holds the seconds that are left, for a script of your own.

## Links

A visitor can enter a whole link, for example a short one. The report is about its site, and a note says so, with a button *Where does this link lead?* For what it does, see
[What the report says](https://github.com/ssurfertuga/Products.SiteReport/blob/main/docs/report.md#where-does-this-link-lead).

The entered link stays in memory for 15 minutes. The address of the page only gets a random token (`site_report_part`), so the link is in no log and no history. The button belongs to
the form, like *Check again*: your question before a check is asked, and the limits for visitors count. Reports made this way are not reused for others who ask for the same site.

**Switch it off:** remove the tick at *Follow links* in the settings. The note stays, the button disappears, the entered link is not kept, and `start` with `follow` raises an error with a message for
the visitor. The setting is on by default. It is for visitors: in the ZMI, those with the permission *SiteReport: Check sites* keep the button.

## PDF files

With the package `reportlab` on the server, finished reports have a link *Download as PDF*. The file is made when somebody opens the link and is not kept. Its limits and font are in the settings;
0 files per visitor means no link. Addresses of the checked site are written as `example[.]com`, so that nobody opens them by accident.

The page with the report delivers the file itself, at its own address with `site_report_pdf=1` added. So it also works when your web server doesn't let visitors reach the object. If your page sets a
`Content-Type` of its own, do that before `report_html` or `result_html`, not after it.

In your own layout, without these two methods, link to the method `sitereport_pdf` with the key of a finished report. Here the address of the object must be reachable:

	<a href="<dtml-var expr="sitereport.absolute_url_path()" html_quote>/sitereport_pdf?key=<dtml-var expr="REQUEST.form.get('site_report', '')" url_quote>" rel="nofollow">Download as PDF</a>

## Reports by email

Create a *MailHost* in your website's folder or above it (product `Products.MailHost`), then enter its id and a sender address in the settings. Finished reports now
have a link *Send by email*. It opens a small form on the same page, in place of the usual one: an email address, and the choice between a link and the complete
report as plain text. Without a MailHost there is no such link. In a complete report, addresses of the checked site are written as `example[.]com`, so that mail programs don't make them clickable.

- Your *Question before a check*, for example a captcha, is asked before an email too.
- Visitors can't write any text of their own. One visitor may send 5 emails in an hour, all visitors together 50 (settings), and one address gets at most 3.
- Choose *Use mail queue* in the MailHost if its server can be slow: otherwise the visitor waits for it.
- If the server refuses an email later, the visitor doesn't learn about it: see Zope's log.

**When the report is gone.** The link in the email also names the site. If the report no longer exists, the page fills in that site and sends the form by itself, so a new
report appears. A small script in the page does this: programs that only fetch the link, such as mail scanners, start nothing.

- With a captcha the script waits for its answer. It knows those that put it into a field whose name ends in `-response`, as Turnstile, hCaptcha and reCAPTCHA do.
- With another question, without JavaScript, or when a Content-Security-Policy forbids scripts in the page, the visitor presses *Check*.
- If a script of your own starts the check, remove the attribute `data-start` of the form first.

## Form and report in different places

	<dtml-var expr="sitereport.form_html(REQUEST)">
	...
	<dtml-var expr="sitereport.result_html(REQUEST)">

The form sends to the page it is on. Only `report_html` receives it: the page must contain `report_html`, or start the check itself with `start`.

## Your own layout

| Method | Gives |
|---|---|
| `start(address, REQUEST, again=False, follow=False)` | starts a check of a website or a public IP address, or finds the report that is there already; returns its key. With `again` a new check, if the setting *Check again after* allows it by now. With `follow` it opens the entered link, follows its redirects and reports on the last site, unless the setting *Follow links* is off. Only in a POST request. Raises an error with a message for the visitor |
| `send(key, address, REQUEST, complete=False)` | sends a finished report to an email address, as a link or complete. Only in a POST request. Raises an error with a message for the visitor |
| `report(key)` | the report, or None: `host`, `name`, `state`, `error`, `created`, `seconds`, `sections`, `credit`, `link` (the names of the sites on the way, after `follow`) |
| `section(key, name)` | the lines of one part, or an empty list |

`state` is `waiting`, `running`, `done` or `failed`. A line has `name`, `value`, `rating`, `advice`, `certainty` and `source`, all of them plain text.
The parts are `warnings`, `link` and `changes` (these two only when there is something to say), `overview`, `network`, `servers`, `encryption`, `certificate`, `chain`, `mail`, `security`, `sharing` and `technology`.

	<dtml-in expr="sitereport.section(REQUEST.form.get('site_report', ''), 'certificate')" mapping>
		<p><dtml-var name html_quote>: <dtml-var value html_quote></p>
	</dtml-in>

`credit` is None, or a mapping with `text` and `url`: a link that your page must show when it uses the location or the network owner, because the licence of the
location files asks for it:

	<a href="<dtml-var url html_quote>" target="_blank" rel="noopener"><dtml-var text html_quote></a>

**Always write `html_quote`.** The values come from other websites and can contain anything.

To show the phishing notice in a place of your own:

	<dtml-in expr="sitereport.section(REQUEST.form.get('site_report', ''), 'warnings')" mapping>
		<dtml-if "name == 'Phishing'">
			<p><strong><dtml-var value html_quote></strong> <dtml-var advice html_quote></p>
		</dtml-if>
	</dtml-in>

## A captcha or another question

Two settings name methods of your website, by id:

- *Addition to the form*: its HTML is put into the form.
- *Question before a check*: called when a visitor sends the form. Only when it returns `ok` does the check start. Any other text is shown to the visitor.
If the method fails or is missing, no check starts.

DTML Methods get the folder and REQUEST as usual. Python Scripts are called without parameters and find the form in `context.REQUEST`.
Both run with the rights of the visitor. If your method needs something visitors may not call, such as an External Method, give the method a proxy role.

A simple example, `sum_question`:

	<label for="sum">Two plus three?</label>
	<input id="sum" name="sum">

and `sum_answer`:

	<dtml-if expr="REQUEST.form.get('sum', '').strip() == '5'">ok<dtml-else>The sum is wrong.</dtml-if>
