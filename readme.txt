=== UVIAR Security Monitor ===
Contributors: uviar
Tags: security, monitoring, login, file integrity
Requires at least: 5.8
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 1.1.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Monitor selected WordPress files, failed logins, and administrator changes with optional alerts. No automatic blocking or repair.

== Description ==
UVIAR Security Monitor is a read-only monitoring plugin that records selected security-related events and optionally sends notifications using the site's existing WordPress email setup.

* Records failed login attempts and alerts when the configured threshold is reached.
* Records administrator account creation and administrator role assignments.
* Compares four selected WordPress core files against locally stored SHA-256 baselines: wp-login.php, wp-settings.php, wp-load.php, and wp-includes/version.php.
* Schedules a daily file scan with WP-Cron; execution depends on site traffic or an external cron trigger.
* Can compare these four files after an administrator explicitly logs out and logs in again, with a deferred check.
* Provides an administrator-only event log, filters, and CSV export. Stores at most 150 events and retains log entries for up to 30 days.
* Shows indicative duration and memory measurements for the last file scan.

Important: This is not a full security suite or malware scanner. A locally stored baseline may already be compromised. No detected changes does not prove a website is safe. The plugin does not block logins or repair or remove files.

== Installation ==
1. Upload and activate the plugin in WordPress.
2. Open UVIAR Security in the WordPress administration menu.
3. Optionally enable email alerts in Settings > Notifications; they are disabled by default.
4. Check Settings > Scans to verify that the daily WP-Cron task is scheduled.
5. Run a manual scan from Scans. On first use, a local baseline is created; this does not establish that the files are trustworthy.

== Frequently Asked Questions ==

= Does the plugin modify files or user roles? =
No. It records and reports events. Only an administrator explicitly resetting the file baseline changes the stored reference hashes.

= When will I receive an email? =
Only when notifications are enabled and the configured conditions are met. WordPress wp_mail() returning success does not guarantee delivery.

= Why might a WordPress update trigger file-change warnings? =
A legitimate update can change monitored files. Verify the update and the files before manually resetting the baseline. The plugin does not automatically mark changes as safe.

= How many files are monitored? =
Four fixed WordPress core files. A full scan of WordPress, themes, and plugins is not provided.

= Can a scheduled scan run late? =
Yes. WP-Cron depends on site activity or an external trigger. The scheduled time is not a guaranteed execution time.

== Privacy ==
The plugin does not store login passwords, raw IP addresses or raw attempted login names. It stores locally keyed fingerprints of source addresses and attempted identifiers for short-window behavioral analysis (up to 200 sources; expired state is pruned on activity or daily cron). Log entries contain a shortened source fingerprint and aggregate counts. Shared IP addresses, proxies and distributed attacks limit accuracy. No classification proves automation or compromise. Log entries may contain timestamps and WordPress administrator user IDs. If email alerts are enabled, messages are sent to the configured, verified alert email address (or the WordPress administration email address if no custom address is configured). No external UVIAR API is used for scans or reports.

== External service: UVIAR Messages ==
Optional UVIAR messages: with explicit administrator consent, the dashboard requests https://uviar.net/wp-json/uviar/v1/messages/security over HTTPS. The server receives the request IP and generic user agent; no site URL, account details or scan results are sent. Disable the connection in Messages at any time. No account is required. The service provides plugin-related messages and is disabled by default. Automatic checks occur when an administrator opens the dashboard, at most once every 15 minutes.

Service endpoint: https://uviar.net/wp-json/uviar/v1/messages/security

Privacy policy and service terms: https://uviar.net/privacy.html

== Changelog ==

= 1.1.0 =
* Improved login behavior monitoring, grouped source events and successful-login correlation.
* Added configurable login alert cooldowns and separate notification controls.
* Improved mobile logbook filters, dashboard layout and severity labels.
* Added English interface and bundled Dutch translations.
* Added optional, consent-based UVIAR messages.
* Improved output escaping and translation compatibility.

= 1.0.3 =
* Fixes the file baseline reset button overflowing its settings panel on narrow screens.

= 1.0.0 =
* Initial public release candidate with file-change monitoring, login events, administrator alerts, event history, and manual and scheduled scans.

= 0.9.19 =
* Updates the WordPress.org readme with English descriptions and a Tested up to header.
* Documents read-only GET parameters to distinguish them from nonce-protected state-changing actions in static analysis.

= 0.9.18 =
* Corrects version metadata and documentation to match the plugin's actual scope and limitations.
* Removes obsolete test-file code from the scanner.

= 0.9.17 =
* Adds indicative scan timing and memory measurements.

= 0.9.16 =
* Displays the scheduled WP-Cron scan status and next run time.

= 0.9.15 =
* Removes the temporary test mode.

== Upgrade Notice ==
= 1.1.0 =
Improved monitoring, notification controls and translations. Existing settings and logs are preserved when updating from 1.0.3.

= 1.0.0 =
Initial release candidate. Existing settings and logs are preserved.

== Source Code ==
The JavaScript source in assets/admin.js is provided in readable, unminified form. No JavaScript build or minification step is required.
