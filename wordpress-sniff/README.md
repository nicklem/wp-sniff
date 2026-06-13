# WordPress Sniff

Temporary WordPress plugin that exposes a read-only technical report for planning,
migration scoping, and model-assisted website analysis.

## Install

1. Open `wordpress-sniff.php`.
2. Replace:

   ```php
   define('WP_SNIFF_TOKEN', 'CHANGE_ME_BEFORE_UPLOAD');
   ```

   with a strong temporary token.
3. Upload the `wordpress-sniff` folder to `wp-content/plugins/`.
4. Activate **WordPress Sniff** in WP Admin.
5. Fetch:

   ```text
   https://example.com/wp-json/wordpress-sniff/v1/report?token=YOUR_TOKEN
   ```

6. Deactivate and delete the plugin when done.

## Behavior

- Does not create settings, options, tables, transients, cron jobs, or activation
  state.
- Uses only read-only WordPress APIs and read-only database queries.
- Refuses to serve data if the token is still `CHANGE_ME_BEFORE_UPLOAD`.
- Returns `403` for missing or invalid tokens.
- Sends no-cache headers on successful responses.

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

## Privacy Notes

The report intentionally does not include post content, option values, users,
emails, auth secrets, salts, cookies, or database credentials. It does include
filesystem paths and table names because those are useful for migration planning.
