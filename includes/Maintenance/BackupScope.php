<?php

declare(strict_types=1);

namespace ShieldX\Maintenance;

defined('ABSPATH') || exit;

/** Network authority for backup controls, site scope for database data. */
final class BackupScope
{
    public static function multisite(): bool
    {
        return function_exists('is_multisite') && is_multisite();
    }

    public static function currentUserAllowed(): bool
    {
        return !self::multisite() || (function_exists('is_super_admin') && is_super_admin());
    }

    public static function binding(): string
    {
        if (!self::multisite()) {
            return '';
        }
        return '|multisite-site|' . (int) get_current_network_id() . '|' . (int) get_current_blog_id();
    }

    /** @return list<string> */
    public static function siteTables($wpdb): array
    {
        if (!is_object($wpdb) || !method_exists($wpdb, 'tables')) {
            return [];
        }
        return array_values($wpdb->tables('blog', true, get_current_blog_id()));
    }

    /** @param array<int,string> $tables */
    public static function allowsTables($wpdb, array $tables, string $setupRestoreId = ''): bool
    {
        if (!self::multisite()) {
            return true;
        }
        if ($setupRestoreId !== '') {
            return $tables === [(new SetupDatabaseSnapshot($wpdb))->eventStageName($setupRestoreId)];
        }
        return $tables !== [] && array_diff($tables, self::siteTables($wpdb)) === [];
    }
}
