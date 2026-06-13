# WordPress Sniff

A temporary, read-only WordPress plugin that produces a single technical report
describing an install — for onboarding an inherited site, migration scoping, and
model-assisted analysis.

It creates no options, tables, transients, cron jobs, or activation state, and
uses only read-only WordPress and database APIs. The report intentionally omits
post content, option values, users, emails, auth secrets, salts, cookies, and DB
credentials.

The shipped plugin lives in [`wordpress-sniff/`](wordpress-sniff/) — that folder
is what gets zipped and dropped into `wp-content/plugins/`. See
[`wordpress-sniff/README.md`](wordpress-sniff/README.md) for install and usage.

## Quick start

1. Upload the `wordpress-sniff` folder to `wp-content/plugins/` and activate it.
2. Go to **Tools → WP Sniff** (needs the `manage_options` capability) and click
   **Download report (.md)** — you get `sniff-<host>-<date>.md`.
3. Deactivate and delete the plugin when done (it leaves no state behind).

A token-gated REST endpoint returning the same report as JSON is available as a
secondary path — see [`wordpress-sniff/README.md`](wordpress-sniff/README.md).

## Development

Dev tooling lives at the repo root (the shipped plugin in `wordpress-sniff/` ships
zero dependencies). `composer install` then:

- `composer test` — PHPUnit unit suite (pure, no WordPress)
- `composer lint` / `composer analyze` — WPCS + PHPStan
- `npm install && npm run wp-env:start` — local WordPress via `@wordpress/env`
- `npm run test:integration` — runs the report against the seeded wp-env

CI (`.github/workflows/ci.yml`) runs the lint/analyze/unit gate plus the wp-env
integration check on every pull request.

## License

[GPL-2.0-or-later](LICENSE).
