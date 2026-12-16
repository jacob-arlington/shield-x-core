<?php

declare(strict_types=1);

namespace ShieldX\Core;

defined('ABSPATH') || exit;

/** Keep later arrivals separate from the batch a mail worker has claimed. */
final class NotificationDigestQueue
{
    private const MAX_ITEMS = 200;
    private const CLAIM_SECONDS = 900;
    private const EMPTY_BATCH = ['created_at' => '', 'updated_at' => '', 'overflow' => 0, 'items' => []];

    public static function append(array $item): bool
    {
        return self::change(static function (array $queue) use ($item): array {
            $queue['items'][] = $item;
            if (count($queue['items']) > self::MAX_ITEMS) {
                ++$queue['overflow'];
                array_shift($queue['items']);
            }
            $queue['created_at'] = $queue['items'][0]['time'] ?? $item['time'];
            $queue['updated_at'] = $item['time'];
            return $queue;
        }) !== null;
    }

    public static function claim(): ?array
    {
        $result = self::change(static function (array $queue): ?array {
            $claim = $queue['claim'] ?? [];
            if ($claim && (int) $claim['expires'] > time()) {
                return null;
            }
            if (!$claim) {
                if (!$queue['items']) {
                    return null;
                }
                $claim['batch'] = $queue;
                $queue = self::EMPTY_BATCH;
            }
            $claim['owner'] = bin2hex(random_bytes(16));
            $claim['expires'] = time() + self::CLAIM_SECONDS;
            $queue['claim'] = $claim;
            return $queue;
        });
        return $result['claim'] ?? null;
    }

    public static function finish(string $owner, bool $sent): void
    {
        self::change(static function (array $queue) use ($owner, $sent): ?array {
            if (($queue['claim']['owner'] ?? '') !== $owner) {
                return null;
            }
            if ($sent) {
                unset($queue['claim']);
            } else {
                $queue['claim']['expires'] = 0;
            }
            return $queue;
        });
    }

    public static function clear(): void
    {
        self::change(static function (array $queue): ?array {
            return $queue['items'] || isset($queue['claim']) ? self::EMPTY_BATCH : null;
        });
    }

    public static function summary(): array
    {
        $queue = (array) get_option(NotificationManager::DIGEST_QUEUE_OPTION, []);
        $claimed = $queue['claim']['batch'] ?? [];
        $pending = (array) ($queue['items'] ?? []);
        $sending = (array) ($claimed['items'] ?? []);
        return [
            'pending_count' => count($pending) + count($sending),
            'oldest_pending_at' => (string) ($sending[0]['time'] ?? $claimed['created_at'] ?? $pending[0]['time'] ?? $queue['created_at'] ?? ''),
        ];
    }

    /** Reapply the change to fresh bytes if another request updated the option. */
    private static function change(callable $mutate): ?array
    {
        global $wpdb;
        if (!isset($wpdb->options)) {
            return null;
        }
        $key = NotificationManager::DIGEST_QUEUE_OPTION;
        try {
            for ($attempt = 0; $attempt < 12; ++$attempt) {
                // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Compare the current database row, including queues created by earlier releases.
                $raw = $wpdb->get_var($wpdb->prepare('SELECT option_value FROM %i WHERE option_name = %s', $wpdb->options, $key));
                if ($wpdb->last_error !== '') {
                    break;
                }
                $current = $raw === null ? [] : maybe_unserialize($raw);
                $queue = (is_array($current) ? $current : []) + self::EMPTY_BATCH;
                $queue['items'] = array_values(array_filter((array) $queue['items'], 'is_array'));
                $next = $mutate($queue);
                if ($next === null) {
                    return null;
                }
                $encoded = maybe_serialize($next);
                if ($raw === null) {
                    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Concurrent first writers must not replace each other.
                    $written = $wpdb->query($wpdb->prepare("INSERT IGNORE INTO %i (option_name, option_value, autoload) VALUES (%s, %s, 'no')", $wpdb->options, $key, $encoded));
                } else {
                    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- A binary predicate preserves intervening changes, including ones differing only in case.
                    $written = $wpdb->query($wpdb->prepare('UPDATE %i SET option_value = %s WHERE option_name = %s AND BINARY option_value = BINARY %s', $wpdb->options, $encoded, $key, $raw));
                }
                if ($written === 1) {
                    wp_cache_delete($key, 'options');
                    if ($raw === null) {
                        wp_cache_delete('notoptions', 'options');
                    }
                    return $next;
                }
                if ($written === false) {
                    break;
                }
            }
        } catch (\Throwable $failure) {
            // A broken mail queue must not interrupt the request that generated an alert.
        }
        \ShieldX\Support\ErrorLog::write('SHIELD-X could not update the notification digest queue.');
        return null;
    }
}
