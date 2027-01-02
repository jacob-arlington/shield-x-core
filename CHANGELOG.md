# Changelog

The WordPress.org-formatted `readme.txt` remains the release-notes source used
by WordPress. This file provides the same concise history for source-package
reviewers.

## 3.0.0

- The firewall checks requests from visitors before other plugins run, finds PHP code hidden in uploaded pictures and files, and stops redirects to other sites that start with "//".
- Requests that another site sends through the browser of a signed-in administrator are now checked. Work on your own admin pages is not affected, except for a virtual patch for a plugin with a known hole.
- Comments and messages about PHP or jQuery, PayPal buttons and newsletter placeholders no longer count as attacks.
- The rules for the uploads folder also refuse to run PHP files there, on servers that read .htaccess.
- File scans compare themes from WordPress.org with the original files, find PHP code inside pictures, and know more ways to hide malicious code. Database scans know more ways too. The first scan after updating reads every file again.
- SHIELD-X checks the newest database backup and restore point once a week, reports damage, and can send an email about it.
- New WP-CLI commands save an encrypted copy of a backup that can be read without the site: "wp shield-x db keygen" and "wp shield-x db export-encrypted".
- Long firewall lists and the vulnerability status no longer slow the site down. Each list of a reputation feed is limited to 10,000 entries. Your own lists have no limit.
- If a cookie consent plugin is active, visitor profiles need the visitor's consent for statistics.
- A recovery link stays valid after failed attempts with a wrong link.
- After a plugin update, the progress window shows a link to your dashboard.
- Extensions: You can connect an AI assistant to your site through MCP. It is off until you set it up, you choose what each assistant may do, and changes that can affect the site wait for your approval.
- Extensions: The AI ranks long lists of plugin vulnerabilities in groups, so models with a smaller limit can be used too.
- Extensions: AI cleanup suggestions are checked for PHP errors and for new code that runs other code, the Cloudflare rules cover more file names, and a task of the server can only be changed with fixed commands.

## 2.9.5

- The firewall finds many more attacks: hidden or split SQL, script and command attacks, attacks in long addresses, cookies and headers, and attacks inside WordPress batch requests.
- The firewall no longer stops many ordinary requests, such as order notes with numbers, "--" or "#", backticks used as apostrophes, passwords like "Cat@123", media uploads by editors, and visits with advertising cookies.
- XML-RPC: when XML-RPC is set to "Allow all", which is also the setting when nothing was chosen, the firewall no longer refuses it. Pingbacks and multicall stay blocked, and wrong passwords still lock the login. To close XML-RPC, choose this under Hardening.
- The request limits recognize WooCommerce logins, password resets and more ways to log in. A new limit for WooCommerce checkout and coupons is off until you turn it on.
- The Firewall page warns when the site sees a proxy instead of its visitors, and offers one button for Cloudflare. Automatic blocks no longer hit a shared proxy.
- The warning that LiteSpeed protection for plugin updates could not be verified no longer appears by mistake right after the rules were written.
- The Hardening page can test more server rules while Lockdown keeps folders read-only. When a rule cannot be tested, the page says why.
- Google Drive copies of update backups finish sooner on sites where a server job runs the scheduled tasks every few minutes, and the upload of a full backup shows its progress.
- WP-CLI: "wp plugin install --force" and "wp theme install --force" work again, with a SHIELD-X backup first.
- When the firewall stops a request because its check took too long, the log shows where the time went.

## 2.9.0

- Security fixes: the hidden login page, the login challenge and the request limits recognize every way to write an address. The firewall checks every file name of an upload with several files. On a network, the administrator of one site can no longer switch off the 2FA check of a network administrator.
- When two WordPress sites share one database, backups and restores leave out the tables of the other site. Back up each site separately.
- Fix full restores after a Setup profile was applied, with emoji on older database settings, and after a slow step or a short connection drop. A missing table no longer blocks a database restore.
- Fix full backups that stopped, and database backups that could not be restored, on sites with many medium-sized tables. Make a new database backup after updating.
- Full restores of large sites need far fewer requests and finish much sooner. The restore page shows during every step that it still works.
- File scans find more backdoors, upload scripts and hidden administrators. A file that only mentions a risky function, for example in a comment, is shown as Medium instead of High. The first scan after updating reads every file again.
- File scans need less memory, and a scheduled scan that the server stopped continues by itself.
- New optional setting "Keep shop pages open during cart refreshes" under Hardening, Rate Limiting: WooCommerce cart refreshes in many open tabs no longer use up the whole request limit. The setting is off until you turn it on.
- Switching Lockdown off on WordPress 7.0 makes all files writable again.
- "Block sensitive files" no longer blocks compressed pages of a page cache, and "Block direct core access" works when WordPress has its own folder.
- Authors and editors can save relative links and code examples while the firewall is in Enforce mode.
- Scheduled backups stay small while Google Drive is full or signed out, and show the real reason.
- One failing advisory no longer stops the vulnerability check, and short severity letters are understood.

## 2.8.4

- New optional Hardening setting "Protect paths outside WordPress": the web server itself refuses hidden files, error logs, keys and leftover installers, and answers missing images and .well-known paths without starting WordPress. The setting is off until you turn it on. SHIELD-X puts the earlier rules back when an important address stops working.
- The download folders of UpdraftPlus, All-in-One WP Migration and BackUpWordPress can be closed for visitors.
- File scans on large sites need much less memory.
- Google Drive uploads and scheduled scans share the time of one request, so servers with strict time limits stop them less often.
- A Hardening restore can test the earlier rules in your browser when the server cannot reach its own website.

## 2.8.3

- Log rotation also removes old scan result folders that versions before 2.7.0 left behind. On sites with many scans this can free several gigabytes. Unfinished and recent scans are kept.
- The Log Rotation page says when old scan folders were kept, and why.
- A log rotation that meets another one still at work now says so, instead of reporting a database error.

## 2.8.2

- The Google Drive copy of an update backup finishes much sooner on sites where a server job runs the scheduled tasks every few minutes. An interrupted copy still continues where it stopped.
- The page selector below the restore point history no longer touches the buttons beside it, on desktop and on phones.

## 2.8.1

- Security fix for WordPress networks: only network administrators can change the files and settings that all sites share.
- A damaged or missing file of an extension no longer stops the site. Only that extension is switched off, and SHIELD-X says which file to repair.
- Fix Setup profiles that could not be applied after a scheduled scan had run.
- Fix database restores with mixed character sets, emoji or unusual column names, and backups made before a move from MySQL 5.7 to 8.
- Updates no longer wait for Google Drive. SHIELD-X saves the backup on your site first, and sends the copy to Google Drive afterwards.
- The first SHIELD-X page after an update opens faster on large sites. The check of the newest backup runs in the background where the server allows it.
- Fix extensions that disappeared for up to an hour when several SHIELD-X pages were opened right after a login.
- Scheduled database scans finish in far fewer runs. Large downloads run apart from file checks, scans no longer start together, and the log shows the time and memory of each scan.
- Busy logs and unusual file names no longer stop a backup. Scheduled Google Drive uploads of large backups continue in steps.
- A copy of settings only no longer counts as a site backup, and an incomplete backup is shown as "Partial".
- A page that was open while someone else saved can no longer overwrite the newer settings. Reload SHIELD-X pages that were open during the update.
- Pressing Enter in a field saves the form, the Overview chart counts each blocked request once, and log times use the time zone of the site.
- Pulse reads larger pages, and its alerts for site words and browser mix can be closed.
- Fields, tables and cards in the admin pages fit small and large screens, and long addresses are shown in full.

## 2.8.0

- New admin design with better contrast and phone layouts, and a save bar that shows unsaved changes.
- Restore points now copy the whole WordPress folder, then only changes. The first backup after updating takes longer and needs more space. Pictures, videos and archives stay optional, and every backup says what it leaves out.
- Backup limits always keep the newest usable full backup. Encrypted update copies are removed with their restore point.
- Much faster Google Drive uploads for large sites. Interrupted transfers continue where they stopped, and backups only in Drive can be deleted.
- Faster, lighter admin pages on large sites.
- A staging copy beside the live site gets its own backup folder, and every site of a network gets the default protection.
- Fix two-factor sign-in with special characters, recovery codes lost during a lockout, Magic Login on other devices, and ways to see usernames.
- Fix full restores on MySQL 8, blocked picture uploads through the REST API, and emergency recovery without HTTPS.
- Infected files hidden with "Ignore once" are reported again, and ignored vulnerabilities are no longer counted. The first scan after updating reads every file.

## 2.7.16

- Sites beside each other on one hosting account no longer share a Recovery folder. The second site moves to its own folder on the next admin page, and existing backups stay in place.
- An action on one site can no longer change or remove the Recovery files of another site.
- A full restore that brings back an older SHIELD-X version can still be finished or rolled back.
- An unfinished restore of a deleted site, or of a site with its own backups, no longer stops the backup cleanup of another site.
- Deleting SHIELD-X also removes the Recovery program files and secrets from a folder that only this site uses.
- Fix an error when SHIELD-X changes the early firewall line and WordPress uses FTP without saved login details.

## 2.7.15

- Fix the refresh of the Recovery files after an update on sites that use system cron. It failed and tried again every hour.
- The log now says when cron or WP-CLI runs as a different system user than the website, which Recovery refuses.
- Scheduled tasks keep the HTTPS address of the full restore page and leave cache clearing after a restore to the website.
- Fix early firewall alerts from scheduled tasks when a site only had no visitors for some hours.

## 2.7.14

- Restore points finish only when every file is saved. An unreadable file is named, and old restore points are removed by your retention settings.
- The full restore page stays signed in while you use it, and an unfinished restore can be continued from the admin area.
- The firewall blocks fewer ordinary messages, quote forms and checkouts, and recognises more hidden database attacks.
- Scans no longer report SHIELD-X's own unchanged files as malware, or ordinary cache changes. Findings have totals and pages.
- Fix scans, storage and database tables when WordPress is in its own folder.
- Fix fixed-version advice, "Clear all" for blocked addresses, mail outage reports and Cloudflare drift.

## 2.7.13

- Removing Early WAF no longer takes the site down when the server still loads its file.
- Recheck and scans keep reporting malware hidden in images and text files. Findings close when the file is gone, and large sites scan faster and within low memory limits.
- Correct two-factor sign-ins no longer count as failed logins. Author pages, new-user emails, protected pages and reset links work with login protection on.
- Fix false firewall blocks, unclear restore progress, scheduled jobs after a restore, the Google Drive backup list, command-line updates and licences on their last day.
- Settings imports keep the current login address, and exports no longer include recovery or cron tokens.

## 2.7.12

- Restore full databases on busy sites and without primary keys, behind a short maintenance page. Improve multisite, large table and interrupted job safety.
- Keep Google Drive backups moving after a removed folder, a full Drive, an expired sign-in or an outage. Restore points stay incremental and missing earlier points upload first.
- Improve scanner accuracy for files, databases and known vulnerabilities, and refuse repairs that cannot be made safely.
- Improve firewall, login protection, rate limits, licensing, scheduled tasks, visitor history and log handling.

## 2.7.11

- Retry verified LiteSpeed checks while WP Toolkit rules take effect. Keep backup authentication consistent across HTTPS and scheduled cron requests.

## 2.7.10

- Verify LiteSpeed disconnect protection on both plugin update routes and preserve WP Toolkit restrictions when wp-admin uses separate rewrite rules.

## 2.7.9

- Help WordPress finish plugin updates and exit maintenance mode after a browser disconnect on supported LiteSpeed hosts.
- Show vendor errors and let administrators continue to the next plugin without skipping its backup.

## 2.7.8

- Retry brief backup lock conflicts during bulk plugin updates.

## 2.7.7

- Preserve current settings when concurrent edits or incomplete forms would overwrite them.
- Improve recurring task recovery and validation of notification schedules.

## 2.7.6

- Prevent false webshell alerts when SHIELD-X scans its own admin and scanner files.
- Preserve existing settings when importing incomplete scan schedules or saving concurrent login security changes.
- Improve scheduled task retries, notification handling and advisory coverage reporting.

## 2.7.5

- Improve scheduled advisory coverage and reduce false malware alerts in plugin files, database content and protected logs.
- Verify plugin files against the installed release and clear stale upgrade backup findings.
- Improve recurring task timing and preserve backup and notification settings.

## 2.7.4

- Reduce HTTP 429 errors for WooCommerce shoppers sharing an IP address by counting cart and checkout refreshes separately during traffic bursts.

## 2.7.3

- Reduce intermittent firewall blocks on WooCommerce and YayCurrency requests when the server pauses a PHP worker during inspection.
- Preserve scan schedules, backup retention and notification preferences when imported settings are incomplete.
- Improve setup previews and handling of incomplete virtual patch records.

## 2.7.2

- Prevent a duplicate page request and browser warning when Human Challenge uses its built-in JavaScript solver.
- Preserve newer schedule settings when saving older forms and improve backup retries and retention checks.
- Improve scan and firewall counts, notification handling, setup previews and log exclusions.

## 2.7.1

- Choose whether to block XML-RPC, allow only verified Jetpack and WordPress.com requests, or allow all. Existing settings are preserved.
- Prevent the firewall from flagging verified Jetpack callbacks as enumeration probes while keeping other firewall checks active.

## 2.7.0

Improve Google Drive backup retries and upload verification. Keep scheduled report times accurate, make incomplete scans and failed database checks clearer, and fix spacing in the plugin update dialog.

## 2.1.0

Keep scheduled backups, restore points and scans in sync when settings change. Improve recovery after interrupted transfers, prevent duplicate notifications and preserve newer firewall and threat feed decisions when background jobs overlap.

## 2.0.257

An expiry extension for an unchanged virtual patch preserves the site's active decision. Changes to a rule or a lapse in enforcement require fresh review.

## 2.0.256

Scheduled scan notifications now respect finding severity and avoid emailing recipients who already received the scheduled report. Configuration transfers preserve notification delivery and digest settings.

## 2.0.255

The firewall allows ordinary online status flags, Markdown separators, simple dotted placeholders and C99 searches. Requests without a usable IP address no longer share a global counter across unrelated pages. Sensitive endpoints retain separate limits using their configured or inherited policy.

## 2.0.254

Cleanup now explains each health check, compares database allocation and removed data, and highlights large Elementor layouts and long revision histories. Administrators see a warning for large selections and can filter recovery archives by verification, expiry or failure.

## 2.0.253

The Cleanup dashboard checks all five sections from Overview. Administrators can review storage by table owner, retain unsaved rules while navigating, refine the preview by record, monitor batch progress and export filtered session summaries. Recovery reports distinguish logical savings from allocated database space.

## 2.0.250

- Keep disabled extensions off when Core updates first. Require a Scheduler update before disabling older versions to protect backups and restores in progress.

## 2.0.249

- Disabled extensions now stay off after a bundle update. Turning Scheduler off restores standalone Pulse and private update checks. Turning it back on reapplies saved intervals.

## 2.0.248

- Keep the next private update check on schedule when WP-Cron runs late. Scheduler now removes duplicate update checks.

## 2.0.247

- Keep Pulse checks on schedule after a delayed WP-Cron run. The private Scheduler add-on removes duplicate checks and preserves the next valid run.

## 2.0.246

- Preserve backup chains during cleanup and show which restore point needs attention when cleanup pauses. Flag interrupted setup restores for review before retrying.
- Keep vulnerability findings open when advisory coverage is incomplete, and distinguish scanned files with long shared path prefixes.
- Retry incomplete database upgrades and report database errors during personal data exports and erasures.
- Retry failed notification digests without losing new arrivals, and preserve Pulse counters when multiple requests write at once.
- Select the newest compatible plugin update and retry Recovery vault refreshes after an update.

## 2.0.221

- Reduce false positives in theme form scripts, identify dangerous encoded PHP callables and authenticate backup and restore checkpoints.

## 2.0.220

- Improve theme scanning, login challenges and account privacy. Authenticate maintenance checkpoints, schedule fresh-site scans and clean up hardening rules on deactivation.

## 2.0.219

- Recognize unsupported hardening origins, repair malformed settings, bound restore lock retries, and report failed CLI steps.

## 2.0.218

- Preserve CLI hardening proof, retry restore locks, and protect WAF and backup form saves against conflicting option names.

## 2.0.217

- Use verified origin-server evidence for CLI hardening. Report colliding settings names and preserve setup lock diagnostics during restore.

## 2.0.216

- Align Jetpack backup authentication, identify rate-limit option conflicts, recognize browser hardening checks in CLI, and report setup lock failures.

## 2.0.215

- Match conditional option writes by exact name. Improve setup locks, cache version updates, and backup filename lookup.

## 2.0.175

- Moved Dashboard widget layout initialization into the lightweight loader so
  Security Trends reaches its top container before viewport-based asset loading
  begins, removing the refresh-until-scroll race.

## 2.0.174

- Repaired unsupported saved WordPress Dashboard contexts so Security Trends
  remains visible instead of appearing only as a checked Screen Options item.

## 2.0.173

- Rendered the WordPress Dashboard Security Trends widget from indexed daily
  counters in the original page response, removing the delayed second
  `admin-ajax.php` bootstrap.
- Kept the initial Dashboard render bounded by skipping audit-log fallback
  scans when aggregate counters are not available.

## 2.0.172

- Accelerated full backup and isolated restore with adaptive file batches up to
  1,000 items, bounded by a 10-second work target, memory headroom, and a 128 MB
  I/O ceiling.
- Increased the license-server connection timeout to 20 seconds and added a
  scoped Fsockopen retry for timeout, DNS, and connection failures while
  preserving TLS verification and avoiding retries for license rejections.
- Reconciled timed-out activations through validation before sending another
  activation request through the alternate transport.

## 2.0.171

- Restored the early WAF bypass for static assets that carry only safe version
  cache-buster parameters, while keeping other query strings inspected.
- Allowed slower deferred admin pages to finish before showing a retryable
  loading error.
- Changed manual license status checks to contact the license server when a
  stored key is invalid or expired instead of reporting a skipped check.

## 2.0.170

- Changed WAF evaluation-budget exhaustion into a non-blocking operational
  warning while preserving enforcement for genuine attack-rule matches.
- Added explicit time-limit and pattern-limit exhaustion telemetry.

## 2.0.3

- Verified proposed `.htaccess` hardening rules through a cache-bypassed
  same-origin browser preflight before applying them, with Cloudflare
  diagnostics and automatic sandbox cleanup.

## 2.0.2

- Preserved scanner reviews, WAF access filters, and other URL-selected admin
  state through deferred page rendering.

## 2.0.1

- Kept detailed admin result messages out of redirect URLs by using
  session-scoped flash notices across SHIELD-X, Recovery, Scheduler, and
  Updates.
- Rejected raw detailed notice text supplied through admin query parameters
  while preserving compact status flags.

## 2.0.0

- Fixed current WC Key Manager activation acknowledgements so a securely bound successful activation stores the encrypted key and active status.

- Removed all retired compatibility paths from runtime, licensing, updates,
  storage, recovery, scheduling, and backup handling.
- Standardized private updates on one current signing key and one detached
  signature, with explicit vendor-authorized license status required.

## 1.0.45

- Fixed private update checks when WC Key Manager acknowledges a root-site
  activation using the hostname only.
- Passed the updater User-Agent through WordPress' canonical HTTP argument as
  well as the request header.

## 1.0.44

- Completed the WordPress.org review follow-up for request sanitization and
  documented bounded raw-request inspection paths used by the WAF.
- Kept scheduled-scan lease ownership atomic while documenting the narrowly
  scoped direct database operations required for compare-and-swap locking.

## 1.0.43

- Updated verifier storage for WordPress.org review: official core and plugin
  archives are staged only in temporary system workspaces and removed after
  use; SHIELD-X retains signed hash metadata only.
- Core repair no longer retains executable backup copies, and configured
  SHIELD-X storage paths inside plugin directories are rejected.

## 1.0.42

- Encrypted opt-in visitor-profiler IP and user-agent data at rest, restored
  complete URL-encoded form fields after WAF inspection, and made database
  table-inventory cache invalidation race-safe.
- Reused validated request and filesystem metadata on hot paths while retaining
  WAF and rate-limit enforcement semantics.
- Removed the private Extensions companion from core SHIELD-X navigation while
  retaining its updater compatibility path.

## 1.0.41

- Made main-plugin private updates fail closed unless the bundled vendor public
  key and detached package signature are both available.
- Required signed main-package staging in the private update-server workflow.

## 1.0.40

- Deferred display-only Malware/Virus and Lockdown scope work so large
  filesystem walks do not delay the admin page; selected scan coverage and
  enforcement are unchanged.
- Hardened license and protected update-feed authorization to require an
  explicit active instance status from the remote service.
- Refined shared admin navigation and controls, and updated the bundled Pulse,
  Recovery, Scheduler, and Updates extensions.
- Added a separate private update-server staging workflow for the versioned
  main package, protected feed files, and update icons.

## 1.0.39

- Hardened add-on discovery, menu callbacks, signed package handling, and
  private extension storage.
- Added recovery-path safeguards, including protected vault handling, password
  verification throttling, atomic rollback-ready mail delivery ownership, and
  signed CLI configuration compatibility.
- Reduced Pulse and Scheduler I/O with deferred Pulse state writes, status and
  schedule caches, bounded first-run delays, and early-WAF heartbeat throttling.
- Hardened scanner, backup, WAF, cron-remediation, uninstall, and update-feed
  validation paths.

## Earlier releases

See `readme.txt` for the complete WordPress-facing history.
