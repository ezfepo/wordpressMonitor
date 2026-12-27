# wordpressMonitor

Keeps a fleet of WordPress sites up to date. wordpressMonitor connects to each site over
SSH and uses [WP-CLI](https://wp-cli.org/) to check and update plugins,
themes, and translation/language packs — then writes a per-site Markdown +
JSON report. It can also process DMARC aggregate reports from Gmail (via the Gmail API, no Claude needed), and
merges everything into one HTML report.

Built for Hostinger-style shared/VPS hosting where each site is reachable
over SSH and has WP-CLI available.

## Requirements

- Node.js `>=24.14`
- SSH access to each WordPress site, with WP-CLI installed on the remote host
- Either a password or a private key per site

## Setup

1. Install dependencies:

   ```sh
   npm install
   ```

2. Configure your sites — copy the example and fill in your own:

   ```sh
   cp sites.json.example sites.json
   ```

   Each entry needs `name`, `sshHost`, `sshPort`, `sshUser`, and `wpPath`
   (the path to the WordPress install on the remote host, relative to the
   SSH user's home directory), plus either `sshPassword` or `sshKeyPath`
   (+ optional `sshKeyPassphrase`) for SSH auth. Optional `excludePlugins` /
   `excludeThemes` arrays skip specific slugs during updates. Optional
   `siteUrl` (e.g. `https://example.com`) is the URL the post-update health
   check fetches; without it, the check derives `https://<domain>` from the
   domain folder in `wpPath`.

   `sites.json` is never committed — it's gitignored, since it holds both
   site info and credentials.

3. Configure local settings and credentials — copy the example:

   ```sh
   cp config.json.example config.json
   ```

   `config.json` is gitignored. It's the **one file for everything local**:
   non-secret settings (retention, Gmail labels, DMARC known senders) and
   credentials (Gmail OAuth tokens, Hostinger API token) live side by side in
   it, so there's a single file to back up or move to a new machine. Every key
   is optional (defaults apply if the file or a key is missing):

   | Key                      | Default     | Meaning                                                                                                                                                              |
   | ------------------------ | ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
   | `retentionDays`          | `3`         | After each run, files older than this are deleted from `.claude/tmp/`, `.claude/logs/` and `reports/`.                                                               |
   | `gmail.labels.dmarc`     | `dmarc`     | Gmail label holding the DMARC aggregate report emails.                                                                                                               |
   | `gmail.labels.wordpress` | `wordpress` | Gmail label holding WordPress notification emails.                                                                                                                   |
   | `gmail.auth`             | none        | `{ clientId, clientSecret, refreshToken }` — OAuth credentials for the Gmail API. Written by `npm run gmail:auth` (see below); you don't normally edit this by hand. |
   | `hostinger.apiToken`     | none        | Hostinger API token (see below). Without it, PHP version checking/bumping is skipped.                                                                                |
   | `dmarc.knownSources`     | none        | Your legitimate senders: `{ "name", "match": [...] }`. Each `match` is a hostname suffix (reverse DNS) or an IP prefix, plain text.                                  |

   A DMARC source that matches and passes alignment is `ok`; one that matches but
   fails is `known-unaligned` (domain status `attention`); one that doesn't match
   any entry is `unknown` (domain status `alert`, possible spoofing).

## Build

The menu runner executes bundled copies of the scripts from `artifacts/release/` (one file per
`src/*.js`, with its dependencies included), so `node_modules/` can be deleted between runs, for
example by a disk cleanup tool. The runner builds them by itself, installing the dependencies first
if they are missing or outdated, when the bundle is missing or older than the sources. To build by
hand:

```sh
npm run build
```

`config.json`, `sites.json`, `state/` and `reports/` stay in the repo root; the bundle holds no
settings or credentials. The commands under Usage run from `src/` and need `npm install`.

## Usage

```sh
npm run wp:update      # check and apply updates on every configured site
npm run wp:check       # dry run — report available updates only, no changes
npm run wp:check-ssh   # validate SSH connectivity/auth per site, no WP-CLI
```

Target a single site instead of the whole fleet:

```sh
node src/update-plugins.js --site <name> [--dry-run]
node src/check-ssh.js --site <name>
```

Each `wp:update` / `wp:check` run writes a timestamped report to `reports/`
(`<timestamp>-wp-update.md` and `.json`, gitignored) and prints a console
summary. One site or category failing doesn't stop the others; the process
exits with code `1` if any site ended up in a non-OK state.

Scripts that change something reject arguments they don't know, so a mistyped `--dry-run` stops
with an error instead of running for real.

### Security checks (post-incident)

`node src/security-check.js [--dry-run] [--site <name>] [--only id[,id]]` runs read-only
checks over SSH, HTTP, TLS and public APIs (`npm run security:check`). Every check can
run alone with `--only`:

| id              | What it looks at                                                                                                                                                                                                     |
| --------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `admins`        | administrators (ID, login, email, created, application passwords); new / removed / modified admins, users with admin capabilities outside the baseline, application passwords, count vs `expectedAdmins` (default 1) |
| `options`       | `siteurl`/`home` vs the domain, `users_can_register`, `default_role`, `admin_email` vs baseline                                                                                                                      |
| `integrity`     | core and plugin `verify-checksums`, mu-plugins vs allowlist, new drop-ins, `auto_prepend_file` / `eval(` / `base64_decode` in `.htaccess`, `.user.ini`, `wp-config.php`                                              |
| `uploads-cron`  | PHP/PHTML/PHAR in uploads, new cron hooks, IOC (`wpsip`, `sendinfo`) in options, hooks, users, mu-plugins, plugins and file names, `api.telegram.org` and obfuscated code in `wp-content`                            |
| `sucuri-audit`  | Sucuri audit queue since the last run: plugin/theme changes, new users, role changes, `.zip`/`.php` uploads, logins from new IPs                                                                                     |
| `db-scan`       | `<script`, `eval(`, `base64_decode`, `<iframe`, hidden links in posts, postmeta, options                                                                                                                             |
| `public-site`   | homepage external domains vs baseline, SEO-spam keywords, redirects to foreign domains (also as Googlebot)                                                                                                           |
| `exposed-files` | `debug.log`, `error_log`, `.git/HEAD`, `.env`, config backups, `.sql`/`.zip` backups, open `xmlrpc.php`, user enumeration                                                                                            |
| `backups`       | **unavailable**: Hostinger's API has no backup endpoint for shared hosting (VPS only)                                                                                                                                |
| `tls`           | TLS certificate expiry (warn < 14 days, alert < 7) and domain expiry from the Hostinger API                                                                                                                          |
| `abandoned`     | inactive plugins/themes, plugins closed on wordpress.org, not updated in 2+ years                                                                                                                                    |

**Baselines** live in `state/security-baseline.json` (gitignored; not in `reports/` because that is purged).
The first run for a site and check learns it silently ("baseline created"). `--accept [--site <name>]`
stores the current state after you reviewed changes; `--dry-run` compares but never writes. Rules that do not
need a baseline (expected admin count, IOC list, PHP in uploads, `users_can_register`...) alert from the first run.
Results go to `reports/<ts>-security.json` as `{site, check, severity: ok|info|warn|alert, details}`; alerts also
show up under "Action needed" in the HTML report and make the exit code `1`.

Optional settings: `security` in `config.json` and per-site fields in `sites.json` (see the example files):
`expectedAdmins`, `allowedMuPlugins`, `dbScanAllowedDomains`, `expectXmlrpc`, `expectUserEnumeration`,
`iocPatterns`, `spamKeywords`, `tlsWarnDays`, `tlsAlertDays`, ...

### Running on demand (menu + HTML report)

`.claude/scripts/run-daily-update.ps1` runs every step as a plain Node script (the bundled copy,
see Build), so Claude Code is not needed to run it (it can also be started from Task Scheduler).
Without arguments it shows a menu; **Enter runs option 1**. Or pass
`-Mode all|wp|security|secdry|secbaseline|dmarc|dryrun|dmarcdry` (and, with
`security`/`secdry`/`secbaseline`, `-Check <id>` for a single security check):

1. **Run everything** (`-Mode all`, the default) — in this order:
   `update-plugins` → `php-check` → `vuln-check` → `wp-mails-fetch` →
   `security-check` (all checks) → `dmarc-fetch` → HTML report.

**Individual steps**

2. **Update WordPress sites** (`-Mode wp`) — `node src/update-plugins.js` updates
   plugins, themes and translations, then `node src/php-check.js` checks/bumps PHP via the
   Hostinger API, then `node src/vuln-check.js` checks every installed
   plugin/theme against the WPVulnerability.net known-vulnerability database,
   then `node src/wp-mails-fetch.js` processes the WordPress notification
   emails (Gmail `wordpress` label, classified by rules, moved to the trash
   afterwards).
3. **Security checks** (`-Mode security`) — `node src/security-check.js`, all checks (see below).
4. **One security check** — pick a check id from a list (`-Mode security -Check <id>`).
5. **Process DMARC reports** (`-Mode dmarc`) — `node src/dmarc-fetch.js`: parses the reports under the Gmail
   `dmarc` label, adds highlights and moves the processed emails to the trash.

**Check only** (changes nothing)

6. **Check WordPress sites** — nothing is updated, no PHP bump, no emails trashed
   (`-Mode dryrun`); the vulnerability check runs the same either way since it is
   read-only.
7. **Check security** (`-Mode secdry`) — `security-check.js --dry-run`: compares with the
   baselines but never writes them.
8. **Check DMARC reports** — parses and reports but trashes nothing, so it can be
   repeated (`-Mode dmarcdry`).

**Baseline**

9. **Accept current state as security baseline** (`-Mode secbaseline`) — run it after
   reviewing a legitimate change (new admin, new plugin domain, ...).

When it finishes it builds `reports/<timestamp>-report.html` (via
`src/build-report.js`) and opens it, then deletes files older than
`retentionDays`. Logs go to `.claude/logs/` (gitignored). No Gmail drafts are
created. Inside a Claude Code session you can also invoke `/wp-update-plugins` or
`/dmarc-check` (the interactive DMARC variant) directly; the runner doesn't use them. `wordpressMonitor Update.bat.example` is a sample
double-click shortcut for the runner.

**Optional:** `src/php-check.js` needs `hostinger.apiToken` set in `config.json`
(generate one at [hPanel → API](https://hpanel.hostinger.com/profile/api)). If
it's missing, the step writes `{ "unavailable": true }` and is skipped —
nothing else in this workflow depends on it.

For each site, it compares the running PHP version to the highest version
Hostinger supports. When a newer version is available **and** no plugin/theme
on that site was flagged by the WP-CLI PHP compatibility check (below), it
auto-applies the bump via the Hostinger API (jumping to the highest supported
version) with no confirmation prompt — this runs unattended on every
invocation, including headless/scheduled runs. A successful bump is reported
as routine info in the report, not as something needing action. If a
plugin/theme was flagged (or the update call itself fails), it's skipped and
reported as an alert instead so it can be reviewed manually first.

The same step also clears a site's Hostinger cache on real runs if that run
actually applied a plugin, theme or translation update there. A failed cache
clear is shown as informational text, not an alert — it doesn't mean the
update itself failed.

## How it works

`src/lib/config.js` reads and writes `config.json`, the one gitignored file
holding both local settings and credentials (Gmail OAuth tokens, Hostinger API
token). Every script that needs a setting or a credential goes through it.

`src/update-plugins.js` connects to each site over SSH ([`ssh2`](https://github.com/mscdex/ssh2))
and runs WP-CLI to detect and apply updates in three categories:

- **Plugins** — `wp plugin list` / `wp plugin update`
- **Themes** — `wp theme list` / `wp theme update`
- **Translations** — `wp language core|plugin|theme list` / `update`, with a
  re-check afterwards so any translation that didn't apply is reported as
  still remaining

It also checks (but never applies) two things that need manual review:

- **WordPress core updates** — `wp core check-update`. Core is never updated
  automatically since a major/minor upgrade can break a site.
- **PHP compatibility** — the site's current PHP version (via `wp eval`)
  compared against WordPress's recommended minimum, plus any installed
  plugin/theme whose `Requires PHP` header exceeds it. This flags outdated or
  unsupported PHP, not "a newer version exists" — a site already on a
  supported version reports OK even if a newer PHP release is available.

Either check finding something marks the site `attention-needed` in the
report, and the HTML report leads with an "Action needed" section summarizing
what to review.

After a real (non-dry-run) run that actually applied a plugin, theme or
translation update on a site, it fetches that site's homepage once (`siteUrl`
in `sites.json`, or `https://<domain>` derived from the domain folder in
`wpPath` when not set) and flags the site `attention-needed` if the response
is 4xx/5xx, the connection fails, or the body contains WordPress's
critical-error marker text. Skipped on dry runs and on sites with zero
updates applied.

`src/php-check.js` reads `src/lib/hostinger.js` (plain `fetch`, no
dependencies) to call the Hostinger API directly — no Claude, no MCP
connector. It reuses the newest `<ts>-wp-update.json`'s `phpCompatibility`
data instead of re-checking compatibility itself, and that same file's
plugins/themes/translations `updated` lists to decide which sites get a
cache clear.

`src/vuln-check.js` queries the public
[WPVulnerability.net API](https://docs.wpvulnerability.com/) (no API key
needed for plugin/theme lookups) for every plugin and theme installed across
all sites — including ones excluded from auto-update, since those are the
most likely to go stale. It reuses the newest `<ts>-wp-update.json`'s
installed-plugin/theme lists instead of listing over SSH again, and queries
each unique slug only once even if it's installed on multiple sites. Flagged
installs appear both in a dedicated report section and in "Action needed".

`src/dmarc-fetch.js` reads the DMARC label through the Gmail API (`src/lib/gmail.js`), runs the parser, writes a rule-based narrative and trashes the parsed threads (not with `--dry-run`). It needs a one-time setup: create a Google Cloud project with the Gmail API enabled and an OAuth client of type **Desktop app** (publish the consent screen "In production", otherwise the refresh token expires after 7 days), then run `npm run gmail:auth`, which saves the resulting OAuth credentials to `gmail.auth` in `config.json`.

`src/parse-dmarc.js` decodes DMARC aggregate report emails (base64url RAW
message → zip/gzip → XML), classifies each source IP against
`dmarc.knownSources` and computes highlights, with no dependencies.
`src/build-report.js` renders the run's JSON results into the HTML report.

`src/check-ssh.js` is a smaller, independent diagnostic: it checks raw TCP
reachability to `host:port` and then attempts an SSH handshake/auth using
the same credential resolution as the updater, so connection problems can be
told apart from update problems.

## Formatting

```sh
npm run prettier
```

Runs Prettier across the repo (config in `.prettierrc`).

## License

[MIT](LICENSE)
