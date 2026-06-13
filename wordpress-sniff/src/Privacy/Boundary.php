<?php
namespace WordPressSniff\Privacy;

final class Boundary
{
    /** Option names whose VALUES are safe to emit. Closed allowlist. */
    private const ALLOWED_OPTIONS = [
        'blog_public',
        'timezone_string',
        'gmt_offset',
        'permalink_structure',
        'category_base',
        'tag_base',
        'db_version',
        'initial_db_version',
    ];

    public static function looksLikeEmail(string $value): bool
    {
        return (bool) preg_match('/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i', $value);
    }

    public static function looksLikeIpv4(string $value): bool
    {
        return (bool) preg_match(
            '/(?<!\d)(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?!\d)/',
            $value
        );
    }

    public static function optionAllowed(string $name): bool
    {
        return in_array($name, self::ALLOWED_OPTIONS, true);
    }

    public static function statement(): string
    {
        return 'No personal data (user/commenter emails, names, IPs, form or '
            . 'order submissions) and no secrets (salts, DB credentials, auth '
            . 'keys) are included. Aggregate counts and structural/config '
            . 'metadata only. The site\'s own identity (name, URLs, absolute '
            . 'paths) is kept for migration scoping.';
    }

    /**
     * Recursively scan an array/string structure for forbidden PII shapes.
     *
     * @param mixed $data
     * @return string[] distinct shape names found ('email', 'ipv4')
     */
    public static function scanForForbidden($data): array
    {
        $found = [];
        self::walk($data, $found);
        return array_values(array_unique($found));
    }

    /**
     * @param mixed $data
     * @param string[] $found
     */
    private static function walk($data, array &$found): void
    {
        if (is_array($data)) {
            foreach ($data as $value) {
                self::walk($value, $found);
            }
            return;
        }
        if (is_string($data)) {
            if (self::looksLikeEmail($data)) {
                $found[] = 'email';
            }
            if (self::looksLikeIpv4($data)) {
                $found[] = 'ipv4';
            }
        }
    }
}
