# WordPress Sniff

Temporary WordPress plugin that produces a read-only technical report (Markdown)
for planning, migration scoping, and model-assisted website analysis. Dependency-
free: it ships no `vendor/` and uses only read-only WordPress and database APIs.

## Install

1. Upload the `wordpress-sniff` folder to `wp-content/plugins/`.
2. Activate **WordPress Sniff** in WP Admin.

## Use (primary): admin download

1. Go to **Tools → WP Sniff** (requires the `manage_options` capability).
2. Click **Download report (.md)**.
3. You get `sniff-<host>-<date>.md` — a single Markdown file with a summary block,
   a `signal: value` migration-flags table, and `⚠` markers on risk findings.
4. Deactivate and delete the plugin when done (nothing to clean up — see below).

## Use (secondary): token REST endpoint

A token-gated REST endpoint returns the same report as JSON. Token-in-URL is itself
a mild leak vector, so the admin download above is preferred.

1. In `wordpress-sniff.php`, replace:

   ```php
   define('WP_SNIFF_TOKEN', 'CHANGE_ME_BEFORE_UPLOAD');
   ```

   with a strong temporary token (the endpoint refuses to serve until you do).
2. Fetch:

   ```text
   https://example.com/wp-json/wordpress-sniff/v1/report?token=YOUR_TOKEN
   ```

   Returns `403` for a missing/invalid token, and no-cache headers on success.

## Behavior

- Creates no settings, options, tables, transients, cron jobs, or activation
  state. Nothing to clean up on delete.
- Uses only read-only WordPress APIs and read-only database queries.
- Bounded filesystem scans (time/item caps `WP_SNIFF_MAX_SCAN_SECONDS`,
  `WP_SNIFF_MAX_SCAN_ITEMS`); truncation is surfaced in the report.

## Data Included

- WordPress version, REST/permalink/debug/cron constants, multisite state.
- PHP/server limits and relevant extension availability.
- Database version, charset/collation, estimated DB size, table prefix, largest
  tables.
- Uploads path/URL, upload size estimate, file counts, top-level upload folder
  sizes.
- Active/inactive plugins, must-use plugins, drop-ins, installed themes.
- Post type/status counts, public post types, taxonomies, media counts, menus,
  sidebars.
- Migration flags for common builders, WooCommerce, cache drop-ins, large DB,
  large uploads, and large media libraries.
- **Custom-code metrics** over the bespoke surface (not-on-wp.org plugins, the
  active/child theme, mu-plugins): size, PHP SLOC, largest file, maturity flags
  (composer/tests/git/namespaces/strict types), and quality smell counts.
- **External-integration signals** — counts and `file:line` locations of outbound
  HTTP calls, hardcoded endpoints, and credential-shaped assignments.
- **Unknowns / to confirm** — a derived list of the report's own blind spots
  (e.g. premium plugin → license transferability unknown; scan truncated →
  coverage incomplete), for turning into stated assumptions in a quote.
- **Scoping signals** — page-builder/editor detection (Elementor, Divi, WPBakery,
  Beaver, Bricks, Oxygen), form plugins, multilingual (WPML/Polylang), ACF
  field-group **structure** (titles, field counts, types, attached post types —
  no field values or labels), WooCommerce **counts + gateway/zone names** (no
  customer/order data), and PHP-vs-WP compatibility (EOL PHP, plugins needing a
  newer PHP).
- **Plugins with available updates** — a count, via an optional outbound wp.org
  request that is **off by default** (the admin page has a checkbox, default on;
  the REST endpoint stays offline unless `?check_updates=true`).

Migration flags are grouped into stable scoping buckets (Included, Out of scope
candidates, Risks, Assumptions) so they map cleanly to a quote.

## Privacy Notes

The report intentionally does not include post content, option values, users,
emails, auth secrets, salts, cookies, or database credentials. It does include
filesystem paths and table names because those are useful for migration planning.
The exact privacy boundary is printed into the report header.

External-integration detection reports **counts and `file:line` locations only** —
the matched URLs and credential-shaped **values are never emitted**, so a hardcoded
secret is flagged as a migration landmine without ever leaking the secret itself.
