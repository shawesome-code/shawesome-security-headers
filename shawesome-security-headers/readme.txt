=== shawesome Security Headers – Per-Site Headers for Single Sites and Multisite ===
Contributors: shawesome
Tags: security headers, content security policy, multisite, x-frame-options, referrer-policy
Requires at least: 6.4
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Reads the HTTP security headers a site already sends, adds missing ones, sets network minimums and collects Content Security Policy reports.

== Description ==

shawesome Security Headers sends HTTP security headers on the frontend of a WordPress site. Each site sets them in its own admin under *shawesome → Security Headers*. It works on a single site and on every site of a network.

= Headers =

Sent by default:

* `X-Frame-Options`: `SAMEORIGIN` (default) or `DENY`
* `Referrer-Policy`: `strict-origin-when-cross-origin` (default), `no-referrer`, `same-origin`, `strict-origin`, `no-referrer-when-downgrade` or `unsafe-url`
* `X-Content-Type-Options`: `nosniff`

Off by default, as they can lock visitors out or break embedded content, and turned on one at a time: `Strict-Transport-Security` (only sent on sites with HTTPS), `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy` and `X-Permitted-Cross-Domain-Policies`.

Each header also offers *Do not send*. The headers reach what WordPress delivers itself; the admin, the login page and the REST API are left alone. The embed template of posts (`/embed/`) gets no `X-Frame-Options`, so posts can still be embedded on other websites.

= Check =

Once a day, and on request, the plugin checks which security headers visitors get. Headers set by the server, a CDN or another plugin are not sent a second time and are shown read-only. The overview lists the headers on pages and on static files, marks deprecated headers and headers that do not arrive, for example because a page cache drops them, and offers configuration for Apache and Nginx to copy. On Apache, the plugin can write this configuration to its own block in the `.htaccess` and keeps the block in line with the settings. Site Health shows the test "Security headers".

= Content Security Policy =

The plugin can send a Content Security Policy, off by default. Start with the mode "Report only", which blocks nothing: browsers report what the policy would block, the Reports tab shows the reports per day and as a list, and the policy suggests the sources the site needs. Switch to "Enforce" when no open violations are left.

A new policy allows the site's own sources and, as WordPress, themes and plugins use them and the plugin does not use nonces, inline scripts and styles (`'unsafe-inline'`). Such a policy limits where scripts and other content are loaded from, but protects against cross-site scripting only to a limited extent.

= Networks =

Activated for the whole network, the network admin sets a minimum per header for all sites; sites can only choose stricter values. The network admin can add a policy with hardening directives that sites cannot weaken, and recommend sources that sites can take over. A list of all sites shows the headers, warnings and the last check of each site.

Activated on single sites of a network, each of these sites works on its own, without network minimums and network policy.

= Notes =

* `X-Frame-Options: DENY` stops page builders such as Elementor, as their editors show the site in a frame.
* `Referrer-Policy: no-referrer` and `same-origin` can stop embedded services that need to know the embedding site, such as YouTube videos.
* Files that do not pass through WordPress, such as uploads, come directly from the web server. Only server configuration adds headers to them.
* Pages delivered without PHP, such as a static export of the site, only get the headers the web server sends.

== Installation ==

1. Upload the folder `shawesome-security-headers` to `/wp-content/plugins/`, or install the plugin under *Plugins → Add New*.
2. Activate the plugin. In a multisite network, activate it for the whole network to use network minimums and the network policy, or on single sites.
3. The defaults apply right away, also on new sites. Change them per site under *shawesome → Security Headers*.

== Frequently Asked Questions ==

= Does it change the admin or the login page? =

No. WordPress sends its own headers there.

= Which requests does the check make? =

Three requests from the server to the site itself: the front page with a short-lived secret token, the front page as visitors get it, and a static file of the plugin. Nothing is sent to other services.

= Why does the policy allow 'unsafe-inline'? =

WordPress and many themes and plugins use inline scripts and styles. Without nonces, which the plugin does not use, a policy without `'unsafe-inline'` blocks them. With it, the policy still limits where content is loaded from, but protects against cross-site scripting only to a limited extent.

= What do policy reports store? =

Browsers send violations of an active policy to an endpoint of the site. The plugin stores them summarized by directive and blocked origin (e.g. `https://example.com` or `inline`) with a counter, dates and up to ten pages of the site they occurred on (without query strings), for 30 days by default (7 or 90 days in the settings of the site). No IP addresses are stored. Reports can be turned off per site. A text for the privacy policy is suggested under *Settings → Privacy*.

= Does it change the .htaccess? =

Only when you click "Add to .htaccess". The plugin then writes its own marked block and updates it when the settings change. Deactivating the plugin removes the block.

= What is removed on uninstall? =

The settings, policies, reports and check results of every site, the network minimums and policy, the block in the `.htaccess` and the daily check. With "Keep settings and reports when the plugin is deleted" in the settings, settings, policies and reports stay. Configuration added to the server by hand is not touched.

== Screenshots ==

1. Overview: the headers visitors get, with value, source and rating, and configuration for static files.
2. Headers: a value per header, each with an explanation.
3. Content Security Policy: mode, directives and suggestions from the reports.
4. Reports: violations per day and as a list.
5. Network: minimum headers for all sites.

== Changelog ==

= 1.0.0 =
* First version.
* Security headers per site, with network minimums in a multisite network.
* Daily check of the headers visitors get, configuration for Apache and Nginx, optional block in the `.htaccess`.
* Content Security Policy with Report only and Enforce, reports, suggestions and network recommendations.
