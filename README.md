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

1. In `wordpress-sniff/wordpress-sniff.php`, replace the placeholder token:

   ```php
   define('WP_SNIFF_TOKEN', 'CHANGE_ME_BEFORE_UPLOAD');
   ```

   with a strong temporary token (the plugin refuses to serve data until you do).
2. Upload the `wordpress-sniff` folder to `wp-content/plugins/` and activate it.
3. Fetch the report:

   ```text
   https://example.com/wp-json/wordpress-sniff/v1/report?token=YOUR_TOKEN
   ```

4. Deactivate and delete the plugin when done.

## License

[GPL-2.0-or-later](LICENSE).
