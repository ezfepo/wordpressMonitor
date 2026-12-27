# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project status

wordpressMonitor maintains WordPress sites hosted on Hostinger. It updates WP plugins, themes and
translations (language packs) across all configured sites over SSH + WP-CLI. Node.js `>=24.14` is required (see
`package.json`).

## Commands

- `npm install` — install dependencies.
- `npm run wp:update` — check and update plugins, themes and translations on every site in
  `sites.json`; writes a Markdown + JSON report to `reports/` (gitignored).
- `npm run wp:check` — same, but dry run (report available updates only, change nothing).
- `node src/update-plugins.js --site <name> [--dry-run]` — run against a single site.
- `npm run security:check` / `node src/security-check.js [--dry-run] [--site <name>] [--only id[,id]]` —
  read-only security checks (admins, options, integrity, uploads-cron, sucuri-audit, db-scan,
  public-site, exposed-files, backups, tls, abandoned); writes `reports/<ts>-security.json`.
  `npm run security:accept` (`--accept`) stores the current state as the new baseline.
- `npm run prettier` — format the entire repo in place with Prettier (`prettier --write .`).

- `npm run build` — bundle `src/` into `artifacts/release/` (see "Running on demand").

Scripts that change something must reject unknown arguments (a mistyped `--dry-run` must never run for
real); those whose only flag is `--dry-run` use `parseDryRun()` from `src/lib/args.js`.

- `npm test` — run the suite with the built-in `node:test` runner (no extra dependencies).
- `npm run test:coverage` — same, with a coverage gate (lines 90%, branches 85%, functions 90%) over
  `src/lib/**` and the scripts that have tests. Run one file with `node --test test/<name>.test.js`.

Tests live in `test/` (shared fakes in `test/helpers.js`). SSH is faked with an object whose `exec(cmd, cb)`
returns an EventEmitter stream; `fetch`, `fs` and `tls` are mocked with `t.mock.method(...)`, so modules must
call them as properties (`fs.readFileSync(...)`), not destructured. Scripts export their pure functions and
only run `main()` under `if (require.main === module)` so tests can import them. `WPM_STATE_DIR` redirects
the baseline/unmatched state files. CI (`.github/workflows/ci.yml`) runs `npm install` (the lockfile is
gitignored), `npm run test:coverage` and `npm run build`.

## Plugin updater architecture

- `src/update-plugins.js` — connects to each site over SSH (`ssh2`) and runs WP-CLI to
  detect and apply updates in three categories: plugins (`wp plugin list/update`), themes
  (`wp theme list/update`) and translations (`wp language core|plugin|theme list/update`,
  with a re-check afterwards so unapplied translations are reported as remaining). It also
  checks (but never applies) WordPress core updates via `wp core check-update`, and PHP
  compatibility (current PHP version vs. WordPress's recommended minimum, plus any
  plugin/theme's `requires_php` exceeding it). All of a site's read-only WP-CLI calls
  (plugin/theme lists, the three language lists, core check, `PHP_VERSION`) run in ONE
  `wp eval` via `WP_CLI::runcommand(..., launch=false)` (`readSiteState()`), so WordPress
  boots once per site instead of once per call (~30% faster); each call keeps its own
  exit code, so one failing read still only fails its own category. Updates still use
  separate `wp ... update` calls, and translations are re-read separately after a real
  plugin/theme update (new versions can bring new language packs).
  If either check finds something, the site status becomes `attention-needed` and the
  report/email flags it as an alert requiring manual action (core update, or a PHP version
  bump in Hostinger hPanel). One site or category failing never aborts the others; exit
  code 1 signals at least one non-ok site. Sites are processed concurrently (`main()`'s
  `runWithConcurrency`, cap `SITE_CONCURRENCY = 5`). All sites share one Hostinger
  server/user; 5 at once measured 16 s vs 24 s at 3 for a dry run with no SSH errors. If
  an SSH error or timeout ever shows up, drop it back to 3 (a real update run does more
  work per site than the dry runs measured).
  After a real (non-dry-run) run that actually applied a plugin, theme or translation
  update on a site, `checkSiteHealth()` fetches that site's homepage once (`siteUrl` in
  `sites.json`, or derived from the domain folder in `wpPath` when not set) and flags it
  as `attention-needed` if the response is 4xx/5xx, the connection fails, or the body
  contains WordPress's critical-error marker text. Skipped on dry runs and on sites with
  zero updates applied, to avoid extra load on every run. Separately, **every** run
  (dry runs included) `checkSecurityHeaders()` makes two GETs per site: the homepage must
  send CSP, HSTS, nosniff and X-Frame-Options, and `wp-login.php` must NOT send a CSP
  (the block editor breaks under it). A failure sets the site to `attention-needed`, shows
  in the report and in "Action needed", and says to re-run `apply-headers.js` for that
  site. It catches a plugin, hPanel or a rewritten `.htaccess` dropping the headers
  `apply-headers.js` set.
- `src/lib/ssh.js` — SSH/WP-CLI plumbing shared by `update-plugins.js` and the security checks
  (`loadSites`, `credentialsForSite`, `sshConnect`, `execCommand` with per-call timeout,
  `shellQuote`, `wpCommand`, `siteUrl`, `CRITICAL_ERROR_MARKER`).
- `src/security-check.js` + `src/lib/security/` — post-incident security checks (the "wpsip"
  backdoor, Jul 2026: valid admin login → uploaded zip → plugin activated → fake admin →
  persistent mu-plugin, `wpsip_*` options, cron event, Telegram control channel; the 5 sites
  share one server user so it spread). **Everything is read-only on the servers.** One module per
  check (`admins`, `options`, `integrity`, `uploads-cron`, `sucuri-audit`, `db-scan`,
  `public-site`, `exposed-files`, `backups`, `tls`, `abandoned`), registered in
  `lib/security/index.js`; each exports `{ id, title, needsSsh, prepare?(sites, shared), run(ctx) }`
  and returns `{ findings: [{severity, message}], snapshot, advance? }`. `security-check.js` opens
  ONE SSH connection per site shared by that site's checks (sites run concurrently, cap
  `SITE_CONCURRENCY = 5`, lower it if SSH errors appear), runs each check once, and a check that
  throws becomes an `alert` row ("check failed") so a blind spot is never silent. `lib/security/common.js`
  has `sh()` (remote snippet under `timeout`, run inside the site folder) and `wpEval()` (PHP body in ONE
  `wp eval`, params passed as base64 JSON; uses `$wpdb`, never `wp db query` — proc_open is disabled; no
  `<(...)`/`/dev/fd` in remote shells). Severities: `ok|info|warn|alert`. Rules that need no baseline
  (expected admin count, IOC list, PHP in uploads, `users_can_register`, `default_role`, config
  directives) alert from the first run; baseline-diff rules wait for a baseline.
  - **Baselines**: `state/security-baseline.json` (gitignored; NOT `reports/` or `.claude/tmp`, which are
    purged), `{version, sites: {<site>: {<check>: {updatedAt, state}}}}`, written atomically once per
    run. The first real run of a site+check learns silently ("baseline created"); `--accept [--site]`
    overwrites with the current snapshot; `--dry-run` compares but never writes. `advance` is what a
    normal real run stores on an existing baseline (only `sucuri-audit`'s `lastEpoch` cursor; known
    IPs are only learned on first run/`--accept`). `WPM_STATE_DIR` overrides the folder (tests only).
  - `admins`: admins by role plus users with admin capabilities (`manage_options`, `install_plugins`...);
    per-user password-hash signature detects modification; application passwords alert unless
    already in the baseline. `options`: siteurl/home host vs the domain folder, `users_can_register`,
    `default_role`, `admin_email` vs baseline. `integrity`: `wp core verify-checksums` (benign:
    `wp-config-sample.php` missing, `error_log` files → info), `wp plugin verify-checksums --all
--format=json` (404 from wordpress.org → "not verifiable", info), mu-plugins vs allowlist (new vs
    baseline = alert, known but unlisted = warn), new drop-ins vs baseline, grep for
    `auto_prepend_file|eval(|base64_decode...` in `.htaccess`/`.user.ini`/`wp-config.php` (lines naming
    `wordfence-waf.php` ignored; only file:line + keyword are reported, never line content).
    `uploads-cron`: PHP in uploads (alert; `uploads/mailchimp-for-wp/debug-log.php` → info), cron hooks vs
    baseline (warn), IOC (`iocPatterns`) in options/hooks/users/mu-plugins/plugins/file names (alert), ONE grep
    pass over `wp-content` for `api.telegram.org` + obfuscation wrappers (`codeScanIgnore`,
    `codeScanKnownFalsePositives` e.g. wpforms-lite `Chain.php` → info). `sucuri-audit`: parses
    `uploads/sucuri/sucuri-auditqueue.php` / `sucuri-auditlogs.php` lines
    `<epoch>_<id>:"Level: user, ip; action; details"` newer than the baseline cursor; alerts on plugin
    install/activate/deactivate/delete (muted to info when made by 127.0.0.1, i.e. WP-CLI updates), user
    created, role/password change, `.zip/.php/.phtml/.phar/.sh` added, theme changes and logins from IPs
    not in `knownIps`; "not available" when the site has no Sucuri files. Replaying the real history
    reproduces the incident (wpsip340.zip, plugin activated, fake user, from 156.221.22.255).
    `db-scan`: `<script`, `eval(`, `base64_decode`, `<iframe`, hidden links in posts/postmeta/options via
    `$wpdb` (transients, `oembed_cache` posts and `dbScanIgnore*Prefixes` skipped, own domain +
    `dbScanAllowedDomains` allowed for `src=`); reports only ID/option name + pattern; hits are stored
    as content hashes in the baseline: new or edited → warn, known and unchanged → info.
    `public-site`: GETs the homepage as a visitor and as Googlebot (manual redirects; a WAF 403 for the fake
    Googlebot is info), external domains from `<script src>`/`<iframe src>`/`<link>` vs baseline (new = alert),
    `spamKeywords` (warn), redirects/meta-refresh/`location=` to foreign domains (alert), critical-error
    marker. `exposed-files`: validates content, not status (soft-404s answer 200 with HTML): log
    patterns, `ref: refs/`, `KEY=value`, `DB_PASSWORD`, `PK`/gzip magic, SQL dump text; open
    `xmlrpc.php` and user enumeration (`/wp-json/wp/v2/users`, `/?author=1`) are warn unless the site sets
    `expectXmlrpc` / `expectUserEnumeration`. `backups`: Hostinger's public API has **no shared-hosting
    backup endpoint** (only `vps_backups_*`), so it always reports `unavailable`; implement `listBackups()` in
    `lib/hostinger.js` if one appears (`maxBackupAgeDays`, default 3, is already in the defaults). `tls`:
    `tls.connect` expiry (warn < `tlsWarnDays` 14, alert < `tlsAlertDays` 7, untrusted = alert) plus domain expiry
    from `GET /api/domains/v1/portfolio` (`hostinger.listDomains()`; `domainWarnDays` 30 / `domainAlertDays` 14;
    domains not in the Hostinger account are skipped). `abandoned`: reuses the newest `wp-update.json`
    (`plugins.installed` / `themes.installed`, now with `status`), deduplicates slugs, asks the WordPress.org
    API (`closed` = alert, last update older than `abandonedYears` = warn, not on wordpress.org =
    "unknown" info, inactive plugin = warn, inactive theme = info).
  - Config: defaults in `lib/security/config.js`, overridden by `config.json` `security` and then by the
    same keys in a site's `sites.json` entry (arrays are merged). Keys: `expectedAdmins` (default 1),
    `allowedMuPlugins` (default hostinger-auto-updates.php, hostinger-preview-domain.php (Hostinger-managed, documented at docs.hostinger.com), installatron_hide_status_test.php,
    _patchstack.php, index.php; e.g. add `gd-system-plugin` per site if legitimate), `iocPatterns`,
    `allowedUploadsPhp`, `allowedTelegramPlugins`, `codeScanIgnore`, `codeScanKnownFalsePositives`,
    `dbScanMaxResults` / `dbScanAllowedDomains` / `dbScanIgnoreOptionPrefixes` / `dbScanIgnoreMetaPrefixes`,
    `spamKeywords`, `maxBackupAgeDays`, `tlsWarnDays`, `tlsAlertDays`, `domainWarnDays`,
    `domainAlertDays`, `abandonedYears`, `expectXmlrpc`, `expectUserEnumeration`.
  - Output: `reports/<ts>-security.json` = `{timestamp, dryRun, checks, results: [{site, check, severity,
details}]}` (not written with `--accept`). `build-report.js` renders a "Security checks" section (table per
    site with warn/alert rows, info as muted text, ok checks collapsed) and feeds every alert into "Action
    needed". Exit code 1 when any alert. These checks replace the old server-side
    `scripts/validate-sites.sh` (removed).
- `sites.json` (gitignored, template in `sites.json.example`) — site inventory and
  credentials in one file: name, sshHost, sshPort, sshUser, wpPath, siteUrl (optional,
  used by the post-update health check), excludePlugins, excludeThemes, optional security fields (see above), plus either
  `sshPassword` or `sshKeyPath` (+ optional `sshKeyPassphrase`) per site. Never committed.
- `.claude/skills/wp-update-plugins/` — interactive-only entry point (`/wp-update-plugins`)
  for use inside a Claude Code session: runs the script only
  (plugins/themes/translations/core-check). The runner (`run-daily-update.ps1`) no longer
  calls it — it runs `node src/update-plugins.js [--dry-run]` directly, then
  `src/php-check.js`, `src/vuln-check.js` and `src/wp-mails-fetch.js`, so a run needs no
  Claude Code install, login or cost, and can be started from Task Scheduler.
- `src/php-check.js` + `src/lib/hostinger.js` — PHP version check/bump via the Hostinger
  API (plain `fetch`, no Claude/MCP). Credentials: `hostinger.apiToken` in `config.json`
  (generate one at hPanel → API). For each site (`username` = `sshUser`,
  `domain` = the folder name inside `wpPath`), calls the Hostinger API's "Get PHP
  details" endpoint (GET `.../php/details`), takes the highest key in
  `php_versions.supported` (sorted numerically), and compares it to the site's current
  version. If higher: checks this run's newest `<ts>-wp-update.json` for that site's
  `phpCompatibility.incompatibleItems` (written by `update-plugins.js`) — if non-empty,
  **does not auto-apply** (outcome `skipped-compat`, reported as an alert). Otherwise, on
  a real run, **auto-applies** via the "Update PHP version" endpoint (PATCH
  `.../php/version`), jumping straight to the highest supported version, with no per-run
  confirmation — this is a standing, explicit user approval covering every future run
  including headless/scheduled ones (outcome `bumped`, reported as routine info, not an
  alert). On `--dry-run`, outcome is `available-dry-run` instead (nothing applied). A
  failed update call is outcome `failed` (alert). Already on the highest version is
  `up-to-date`. The same script also clears each site's Hostinger cache (DELETE
  `.../cache/clear`) on real runs where that site's newest `<ts>-wp-update.json` entry has
  a non-empty plugins/themes/translations `updated` list — recorded as `cacheClear`:
  `cleared` / `failed` / `skipped-no-changes` (dry run, or nothing applied). A failed
  cache clear is informational only (`build-report.js` shows it as muted text, never an
  alert) — it doesn't mean the update failed. Writes `reports/<ts>-php.json` as
  `{"sites":[{"site","current","highest","outcome","newVersion","reason","error","cacheClear"}]}`,
  or `{"unavailable": true}` if `hostinger.apiToken` isn't set in `config.json` —
  `build-report.js` reads this file as-is and needs no changes. This is the one part of
  the workflow that changes live hosting config unattended; everything else (plugins,
  themes, translations, core updates) stays either
  auto-applied-but-reversible (WP-CLI update) or alert-only (core, and the WP-CLI PHP
  floor check in `update-plugins.js`).
  WordPress notification emails are **not** handled by this script: the runner calls
  `node src/wp-mails-fetch.js [--dry-run]` after it (Gmail API via `src/lib/gmail.js`,
  label `gmail.labels.wordpress`), which classifies Sucuri / Wordfence / Limit Login
  Attempts / core notices by rules (`kind`, `actionNeeded`, `site` from `sites.json`),
  writes `<ts>-wp-mails.json` and trashes the threads read (not with `--dry-run`).
- **Unmatched-mail registry** (`src/lib/unmatched.js`): every mail `wp-mails-fetch.js` classifies as
  `other` (no rule matched) is appended to `state/unmatched-mails.json` (gitignored, never purged;
  `{version, entries:[{id, run, date, from, subject, site, pattern}]}`), on dry runs too — `id` =
  hash of threadId+date+subject makes it idempotent. `pattern` = sender address + subject with IPs,
  domains and numbers masked, so look-alike mails group together. `build-report.js` renders an
  "Unmatched emails (rule candidates)" section (count per pattern, sites, first→last seen, "+N new"
  for this run, `add a rule?` when a pattern has 2+ mails). When you add a rule for a pattern,
  nothing else is needed: new mails stop being recorded, old entries stay as history.
  `npm run mails:backfill` (`src/backfill-unmatched-mails.js [--dry-run]`) rebuilds the registry from
  the `reports/*-wp-mails.json` files still on disk; safe to re-run.
- `src/apply-headers.js [--site <name>] [--dry-run]` — writes each site's security headers
  (HSTS, nosniff, X-Frame-Options, Referrer-Policy, Permissions-Policy and one enforced
  Content-Security-Policy) into its `.htaccess`, between marker comments ("BEGIN/END
  wordpressMonitor security headers"). The CSP is built from optional `sites.json` fields:
  `cspFrameSrc` (extra frame origins: embeds, reCAPTCHA, payment frames) and
  `cspScriptSrcExtra` (e.g. `'unsafe-eval'` for a plugin that can't run without it —
  keep it temporary; no site uses it now: EZFEPO's Ninja Forms form was replaced by
  WPForms and the exception removed on 2026-10-03). CSP is
  **not sent for `/wp-admin/` and `/wp-login.php`**: the block editor needs `blob:`
  frames/workers, `unsafe-eval` and Jetpack/WordPress.com frames, so a policy strict
  enough to matter breaks it; the other headers go everywhere. Hostinger runs LiteSpeed,
  which ignores `SetEnvIf`/`RewriteRule ... env=!VAR` conditions (tested) but honors
  `<If>` + `Header unset`, which is what the block uses. The old `.htaccess` is copied to
  `.htaccess.bak-<ts>` first and restored automatically if the homepage errors or loses
  its CSP; afterwards it checks that the homepage has CSP and that `wp-login.php` and a
  `/wp-admin/` file don't. `--dry-run` changes nothing and shows whether the generated
  policy matches what each site sends today. New third-party embed or form plugin? Add
  its origin to `cspFrameSrc` (test with a browser console open) and re-run.
- `src/vuln-check.js` + `src/lib/version.js` — known-vulnerability check via the
  [WPVulnerability.net API](https://docs.wpvulnerability.com/) (plain `fetch`, no Claude,
  no API key: `/plugin/{slug}/` and `/theme/{slug}/` are public). Read-only — no
  `--dry-run` distinction, nothing is ever changed or trashed. Reuses the newest
  `<ts>-wp-update.json`'s `plugins.installed` / `themes.installed` (written by
  `update-plugins.js`'s `listItems()`, which already fetches name+version for every
  installed plugin/theme, not just ones with an update) instead of re-listing over SSH —
  deduplicates slugs across all sites so each unique slug is queried once. Checked
  plugins/themes include ones excluded from auto-update via `excludePlugins`/
  `excludeThemes` in `sites.json`, since those are exactly the ones most likely to go
  stale. For each vulnerability entry returned, the installed version is tested against
  `operator.min_version`/`min_operator`/`max_version`/`max_operator` (PHP
  `version_compare()`-style `lt/le/eq/ne/gt/ge`, via `satisfiesOperator()` in
  `src/lib/version.js`); a slug the API doesn't recognize (HTTP 404 — a plugin not
  hosted on WordPress.org, e.g. a premium plugin or an internal `_`-prefixed
  mu-plugin-style name) is not treated as an error, but it is named, not just counted,
  in the log and the report (e.g. `_patchstack` on 4 sites), since nothing is known about
  its vulnerabilities. Writes `reports/<ts>-vuln.json` as
  `{"checked","flagged":[{"site","kind","slug","installedVersion","name","unfixed","fixedIn","sources"}],"skipped":[{"kind","slug","sites"}],"errors"}`
  (`checked` = unique slugs, not installs), or `{"unavailable": true}` if no
  `wp-update.json` exists yet. `build-report.js` renders a
  "Known vulnerabilities" section (with a "Not checked" line) and feeds every flagged install into "Action needed"
  (these are real, outstanding vulnerabilities — always an alert, unlike the PHP cache-
  clear step above).

## Running on demand

There is no scheduled automation. `.claude/scripts/run-daily-update.ps1` (triggered from a
desktop `.bat`, see `wordpressMonitor Update.bat.example`) shows a menu, or takes
`-Mode all|wp|security|secdry|secbaseline|dmarc|dryrun|dmarcdry` and, for the security modes, `-Check <id>`.
Pressing **Enter runs option 1**. Menu: **1 Run everything** (`all`: `update-plugins.js` → `php-check.js` →
`vuln-check.js` → `wp-mails-fetch.js` → `security-check.js` (all checks) → `dmarc-fetch.js` → report);
**Individual steps** — 2 Update WordPress sites (`wp`: update-plugins + php-check + vuln-check + wp-mails),
3 Security checks (`security`), 4 One security check (submenu, `security -Check <id>`), 5 Process DMARC
reports (`dmarc`); **Check only** (changes nothing) — 6 Check WordPress sites (`dryrun`:
`update-plugins.js --dry-run` + `php-check.js --dry-run` + `vuln-check.js` + `wp-mails-fetch.js --dry-run`),
7 Check security (`secdry`, `security-check.js --dry-run`), 8 Check DMARC reports (`dmarcdry`,
`dmarc-fetch.js --dry-run`); **Baseline** — 9 Accept current state as security baseline (`secbaseline`,
`security-check.js --accept`; no report is built). When done,
`src/build-report.js` merges the run's JSON into `reports/<ts>-report.html`, which is opened
automatically. This replaced the old Gmail-draft report. `npm run report` rebuilds it by hand.

The runner executes the bundles in `artifacts/release/` (`npm run build`, `scripts/build.js`, esbuild:
one file per `src/*.js` with `ssh2` inlined), so `node_modules/` is disposable (disk cleanup tools may
delete it). It rebuilds only when the bundle is missing or older than `src/`, `scripts/` or `package.json`,
installing dependencies first when they are missing or don't satisfy `package.json` (`npm ls`).
Running `src/` directly or through `npm run` still needs `npm install`. Resolve repo paths with `ROOT` from `src/lib/root.js`, never from `__dirname`.

- `config.json` (gitignored, template in `config.json.example`) — the **one file** for
  every local setting and credential; every key is optional and falls back to the default
  shown: `retentionDays` (default 3), `gmail.labels.dmarc` / `gmail.labels.wordpress`
  (default `dmarc` / `wordpress`) — the Gmail labels the skills read from —
  `gmail.auth` (`{ clientId, clientSecret, refreshToken }`, written by `npm run gmail:auth`,
  read by `src/lib/gmail.js`), `hostinger.apiToken` (read by `src/lib/hostinger.js`), `security` (see the security-check section for its keys), and
  `dmarc.knownSources` (your legitimate senders; default none, so every source shows as
  `unknown`). `src/lib/config.js` (`readConfig()` / `updateConfig()`) is the single
  read/write path every script uses — the skills, the runner, `parse-dmarc.js`, `gmail.js`,
  `hostinger.js` and `gmail-auth.js` all go through it instead of reading the file directly.
- **Cleanup**: after every run the script deletes files older than `retentionDays` from
  `.claude/tmp/`, `.claude/logs/` and `reports/`, so the HTML report is the only record
  while it exists.
- **DMARC** (`src/dmarc-fetch.js`, no Claude): the runner's `dmarc`/`dmarcdry` modes run `node src/dmarc-fetch.js [--dry-run]`, which talks to the Gmail API directly (`src/lib/gmail.js`, plain fetch, scope `gmail.modify`), parses with `parse-dmarc.js`, builds a rule-based `narrative` and trashes parsed threads (not with `--dry-run`). Credentials: `gmail.auth` in `config.json` (clientId, clientSecret, refreshToken), written once by `npm run gmail:auth` (Google Cloud project, Gmail API enabled, OAuth client type Desktop app; publish the consent screen "In production" or the refresh token expires after 7 days). The manual skill below remains for interactive use. **DMARC skill** (`.claude/skills/dmarc-check/`): reads threads under the dmarc label, saves each
  raw message to `.claude/tmp/dmarc/`, `src/parse-dmarc.js` extracts and parses the
  zip/gzip XML (ZIP CRC is not verified on purpose — some senders ship bad CRCs), classifies
  source IPs via reverse DNS against `config.json` (`dmarc.knownSources`) (`ok` / `known-unaligned` /
  `unknown`), computes highlights and a per-domain status, and the skill adds an English
  `narrative`. Successfully parsed threads are moved to Gmail trash (recoverable 30 days);
  unparseable ones stay. Update `config.json` (`dmarc.knownSources`) when mail moves fully to Titan.
- `src/lib/format.js` holds the shared timestamp helpers (report time zone = the machine time zone, override with the `TZ` environment variable).

### Where the run output lives

- `reports/<timestamp>-report.html` — the human report (action needed, sites, WordPress
  emails, DMARC highlights).
- `reports/<ts>-wp-update.md|json`, `<ts>-php.json`, `<ts>-vuln.json`, `<ts>-security.json`, `<ts>-wp-mails.json`,
  `<ts>-dmarc.json` — the inputs the HTML is built from.
- `.claude/logs/<timestamp>-<wp-update|wp-check|dmarc-check>.log` (+ `.jsonl` raw stream).
- `state/security-baseline.json` — security baselines (gitignored, never purged).
- All gitignored.

## Formatting

Prettier config is in `.prettierrc`: single quotes, semicolons, 2-space indentation, no trailing
commas, CRLF line endings, 80-char print width (20 for JSON files). VS Code is set up to format
on save using Prettier for JS/JSON/Markdown/shell/XML files (`.vscode/settings.json`), and
ESLint is enabled with flat config expected (no `eslint.config.js` exists yet).

## Plans and temp files

- **Plans** go in `.claude/plans/` (repo root). Never write plans to the user-global `~/.claude/plans/` or to `docs/` subfolders. Create the folder if it doesn't exist.
  Track progress with `- [ ]` / `- [x]` checklists inside the plan. When every step is checked, move the plan to `.claude/plans/archive/` (after recording any lasting decision in this file).
- **Scratch / temp files** go in `.claude/tmp/` (repo root). Never use the OS temp dir or a `tmp/` folder at project or subfolder level.
