<?php
/**
 * Integration check — runs inside wp-env via WP-CLI (`wp eval-file`).
 *
 * Exits non-zero on failure. Prints ONLY pass/fail + counts, NEVER report
 * contents (PII guardrail: stdout enters the model context).
 *
 * Self-bootstraps the plugin autoloader so it works whether or not the slim
 * bootstrap has been wired yet.
 */

if (!defined('ABSPATH')) {
    fwrite(STDERR, "must run under WP-CLI\n");
    exit(2);
}

use WordPressSniff\Report\Collector;
use WordPressSniff\Report\MarkdownRenderer;
use WordPressSniff\Privacy\Boundary;

if (!class_exists(Collector::class)) {
    require WP_PLUGIN_DIR . '/wordpress-sniff/src/Autoloader.php';
    (new \WordPressSniff\Autoloader('WordPressSniff\\', WP_PLUGIN_DIR . '/wordpress-sniff/src'))->register();
}

$report = (new Collector())->collect();
$md = (new MarkdownRenderer())->render($report);

$failures = [];

// 1. Required top-level keys present.
$required = ['site', 'wordpress', 'server', 'database', 'filesystem',
    'themes', 'plugins', 'content', 'migration_flags', 'scoping', 'code_metrics',
    'unknowns', 'boundary', 'warnings'];
foreach ($required as $key) {
    if (!array_key_exists($key, $report)) {
        $failures[] = "missing key: {$key}";
    }
}

// 2. Boundary: the SPECIFIC seeded PII must never appear (the meaningful test —
//    a comment with this email + IP exists in the DB; the report must not leak it).
$seededEmail = 'leak@example.com';
$seededIp = '203.0.113.7';
$haystack = $md . ' ' . wp_json_encode($report);
if (strpos($haystack, $seededEmail) !== false) {
    $failures[] = 'seeded comment email leaked into report';
}
if (strpos($haystack, $seededIp) !== false) {
    $failures[] = 'seeded comment IP leaked into report';
}

// 3. Boundary: generic shape scan. Emails are reliable (near-zero false positive).
$shapes = Boundary::scanForForbidden($report);
if (in_array('email', $shapes, true)) {
    $failures[] = 'report contains an email-shaped string';
}
// ipv4 shapes are reported for visibility; version strings (e.g. 1.2.3.4) can
// trip the detector, so this is informational, backed by the strict seeded-IP
// check above.
$ipv4Note = in_array('ipv4', $shapes, true) ? ' [note: ipv4-shaped string present — verify it is a version, not an IP]' : '';

// 4. Renderer produced a document with the summary block.
if (strpos($md, '## Summary') === false) {
    $failures[] = 'rendered markdown missing summary block';
}

// 6. Scoping section is structurally present, and the wp.org updates check is
//    OFF by default (the report stays offline unless explicitly requested).
$scoping = isset($report['scoping']) && is_array($report['scoping']) ? $report['scoping'] : [];
foreach (['frameworks', 'php_compat', 'acf', 'woocommerce', 'updates'] as $k) {
    if (!array_key_exists($k, $scoping)) {
        $failures[] = "scoping missing key: {$k}";
    }
}
if (isset($scoping['updates']['checked']) && $scoping['updates']['checked'] !== false) {
    $failures[] = 'scoping.updates.checked is not false — report made an outbound call by default';
}
foreach (['builders', 'forms', 'multilingual'] as $k) {
    if (!array_key_exists($k, (array) ($scoping['frameworks'] ?? []))) {
        $failures[] = "scoping.frameworks missing key: {$k}";
    }
}

// 5. CodeMetrics ran over the seeded not-on-wp.org plugin (acme-custom), and its
//    external-coupling credential VALUE never leaks (the §2 guarantee, end-to-end).
$seededSecret = 'sk_live_DONOTLEAK_0001';
$seededEndpoint = 'api.acme.test';
if (strpos($haystack, $seededSecret) !== false) {
    $failures[] = 'seeded plugin credential VALUE leaked into report';
}
if (strpos($haystack, $seededEndpoint) !== false) {
    $failures[] = 'seeded plugin endpoint host leaked into report';
}
$surfaceCount = isset($report['code_metrics']['surface_count']) ? (int) $report['code_metrics']['surface_count'] : 0;
if ($surfaceCount < 1) {
    $failures[] = 'code_metrics surface_count is 0 — seeded custom plugin not detected';
}
// The seeded credential assignment should derive an "integrations" unknown.
$hasIntegrationsUnknown = false;
foreach ((array) $report['unknowns'] as $u) {
    if (isset($u['area']) && $u['area'] === 'integrations') {
        $hasIntegrationsUnknown = true;
    }
}
if (!$hasIntegrationsUnknown) {
    $failures[] = 'no integrations unknown derived from the seeded credential';
}

if ($failures === []) {
    WP_CLI::success(sprintf(
        'collector-check OK (%d top-level keys, %d chars rendered)%s',
        count($report),
        strlen($md),
        $ipv4Note
    ));
    exit(0);
}

foreach ($failures as $f) {
    WP_CLI::warning($f);
}
WP_CLI::error('collector-check FAILED');
