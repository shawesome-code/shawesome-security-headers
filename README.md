# shawesome Security Headers – Per-Site Headers for Single Sites and Multisite

Sends HTTP security headers on the frontend of a WordPress site, set per site in its admin. Works on a single site and on every site of a network.

By [shawesome](https://shawesome.de/) · Open source under the [GNU General Public License v2 or later](LICENSE).

This plugin is in early development. It currently sends the headers below and a Content Security Policy; further security headers are planned.

## Headers

| Header                   | Values                                                                                                                       | Default                           |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------------------- | --------------------------------- |
| `X-Frame-Options`        | `SAMEORIGIN`, `DENY`                                                                                                         | `SAMEORIGIN`                      |
| `Referrer-Policy`        | `strict-origin-when-cross-origin`, `no-referrer`, `same-origin`, `strict-origin`, `no-referrer-when-downgrade`, `unsafe-url` | `strict-origin-when-cross-origin` |
| `X-Content-Type-Options` | `nosniff`                                                                                                                    | `nosniff`                         |

- Each header also offers *Do not send*, which leaves it alone
- The headers only reach what WordPress delivers itself; the admin, the login page and the REST API are not touched

`X-Frame-Options`:

- `DENY` stops page builders such as Elementor, as their editors show the site in a frame
- The embed template of posts (`/embed/`) gets no header, so posts can still be embedded in other websites
- The preview of the Customizer keeps working with `DENY`, as WordPress sets `SAMEORIGIN` for it

`Referrer-Policy`:

- `no-referrer` and `same-origin` can stop embedded services that need to know the embedding site, such as YouTube videos

`X-Content-Type-Options`:

- Files that do not pass through WordPress, such as uploads, come directly from the web server, which has to send the header for them

## Planned headers

These headers can already be selected and saved under *Not active yet*, but **are not sent yet**. They are marked with `planned` in `shawesome_sh_headers()`, and the reset button leaves them alone.

- `Strict-Transport-Security`
- `Permissions-Policy`
- `Cross-Origin-Opener-Policy`
- `Cross-Origin-Resource-Policy`
- `X-Permitted-Cross-Domain-Policies`

## Content Security Policy

The tab *Content Security Policy* sets the policy of a site: a mode, and per directive its sources as entries that can be added and removed; further directives are added with *Add directive*.

- Modes: *Off* (default, nothing is sent), *Report only* (`Content-Security-Policy-Report-Only`), *Enforce* (`Content-Security-Policy`)
- A new policy starts with `default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; object-src 'none'; base-uri 'self'`. Without nonces, WordPress needs `'unsafe-inline'` for its own inline scripts and styles, so the policy protects against cross-site scripting only to a limited extent
- Sources are checked when saving: keywords, hashes, schemes and host sources only. Invalid sources are not saved and are shown once more with the reason, with a hint for typos such as `https//…` or `self` without quotes; `'unsafe-inline'`, `'unsafe-eval'` and `*` are marked as risky
- `frame-ancestors` can replace `X-Frame-Options`; the embed template of posts gets none. The preview of the Customizer is not affected, as WordPress replaces the policy there with `frame-ancestors 'self'`
- Policies set externally stay; the plugin adds its own, and browsers apply all of them

In a network, the network admin sets a second policy with hardening directives only (`object-src 'none'`, `base-uri 'self'`, `upgrade-insecure-requests`, `frame-ancestors`) and its own mode. Every site gets it as a separate policy, so a site cannot weaken it. Policies with the same mode share one header, separated by a comma, which browsers read as separate policies.

### Reports

Each policy reports violations to the REST route `shawesome-sh/v1/report` of its site (`?policy=site` or `?policy=network`) with `report-uri`; on sites with HTTPS also with `report-to` and the header `Reporting-Endpoints`. On HTTP, browsers do not use the Reporting API, and Chrome ignores `report-uri` when `report-to` is present, so `report-to` is left out there.

- The endpoint is public, as browsers send reports without authentication. It accepts at most 64 KB per request and 60 requests per minute per site (then 429), and drops reports for a policy that is off, for documents of other hosts and from browser extensions
- Reports are summarized in the table `{prefix}shawesome_sh_reports` by site, policy, directive (`script-src-elem` counts as `script-src`) and blocked origin (`scheme://host[:port]` or a keyword like `inline`), with a counter, the first and last occurrence, and up to ten pages of the own host they occurred on (path without query string). No IP addresses are stored
- Rows are deleted 30 days after they last occurred (daily cron), and when a site is deleted
- The tab *Reports* lists them with the page, filtered by directive, period (24 hours, 7 or 30 days) and policy (in a network), with a search in hosts and pages; on a site its reports of both policies, in the network admin those of all sites
- On a site, the tab *Content Security Policy* shows the open reports of the site policy as *Suggestions*: an origin or `data:`/`blob:` can be applied with one click (a directive that is not set yet starts with the sources of `default-src`), ignored or deleted; ignored ones can be shown again, and an applied source is removed like any other. `'unsafe-inline'`, `'unsafe-eval'` and `*` are never suggested; inline code and `eval` are shown as risky with the page they came from
- While a policy is active, the tab *Content Security Policy* shows the number of open violations, which the mode *Enforce* would block
- New open violations show a notice on the dashboard and the plugins screen to users who manage the site (in the network admin: the network); it goes away when the reports are opened or the notice is dismissed
- Optional, per site and off by default: a daily email with new violations, to the admin email of the site or another recipient, sent with the daily check
- A text for the privacy policy is suggested under *Settings → Privacy*

## Check

The plugin checks which security headers a site already sends: right after activation, then once a day by cron, and with *Check now* on the Overview tab:

- Pages: the front page with a short-lived secret token, so the plugin leaves out its own headers and only those of the server, a CDN or other plugins remain
- Pages as visitors get them: the front page without token, to see whether the plugin's headers arrive (a page cache may drop them)
- Static files: a file of the plugin, served by the web server without WordPress

Results:

- A header set externally is not sent by the plugin and is read-only on the Headers tab; the plugin cannot override it
- Headers that do not arrive and headers missing on static files come with configuration for `.htaccess` (Apache) and Nginx to copy
- Deprecated headers (`X-XSS-Protection`, `Expect-CT`, `Public-Key-Pins`, `Feature-Policy`) are listed
- A failed check names the reason (loopback blocked, timeout, SSL, HTTP authentication, maintenance mode, redirect to another domain, HTTP status) and keeps the last result
- Site Health shows the test "Security headers"
- In a network, the daily check runs on the main site and checks 10 sites per run

## Network

In a network, *shawesome → Security Headers* in the network admin has two tabs:

- *Minimum rules*: a minimum per header for all sites. Sites can choose stricter values (higher rank in `shawesome_sh_headers()`, equal ranks count as the same), never weaker ones; weaker values are disabled on the site and refused when saving. Headers set externally on a site are not affected. Saving checks all sites again.
- *Sites*: all sites with a badge per header, headers set externally, warnings (failed checks, headers that do not arrive, conflicting values, headers set externally below the minimum, headers missing on static files, deprecated headers) and the time of the last check; bulk action *Check selected*, search, and a link to the page of each site. Headers set externally on several of the listed sites are summarized above the table.

`Strict-Transport-Security` applies to a whole host. In a network with subdirectories, sites under the domain of the network share the host, so the network value is used for them and they see it read-only; sites with an own domain treat it as a minimum. In a network with subdomains, `includeSubDomains` on the main site applies to every site, and the plugin warns about it.

## FAQ

The tab *FAQ* answers common questions about headers set externally, `Header always set`, page caches, static files, the network, getting started with a Content Security Policy, reports and uninstalling.

## Settings

As soon as the plugin is active, the default applies, also on new sites. The setting is under *shawesome → Security Headers* in the admin of each site.

## For developers

- Site option `shawesome_sh_settings` – array with one value per header, by the keys of `shawesome_sh_headers()`, `''` means no header
- Site option `shawesome_sh_csp` and network option `shawesome_sh_csp_network` – mode and directives of the policies
- Network option `shawesome_sh_network` – minimum per header, `''` means no minimum
- `shawesome_sh_effective_settings()` – the value each header gets on a site after the network minimum
- Site option `shawesome_sh_probe` – result of the last check per target (`pages`, `live`, `static`); also the name of the cron hook, of the token transient (`_token`) and of the network option of the batches (`_offset`)
- `shawesome_sh_evaluate()` – status per header (`external`, `plugin`, `dropped`, `missing`, and whether the value comes from the network), used by the overview, the list of sites and the header filter
- `shawesome_sh_headers()` maps each value to a rank (higher is stricter, equal ranks meet the same minimum) and gives each header a `scope`: `host` for `Strict-Transport-Security`, `page` for the others

## Requirements

- WordPress 6.4+ (single site or multisite)
- PHP 7.4+

## Installation

Copy the folder `shawesome-security-headers/` to `wp-content/plugins/` and activate the plugin, in a multisite network for the whole network.

## Repository layout

- `shawesome-security-headers/` – the plugin (translation template in `languages/`)

## License

Copyright © shawesome.

This program is free software; you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation; either version 2 of the License, or (at your option) any later version. See [LICENSE](LICENSE).
