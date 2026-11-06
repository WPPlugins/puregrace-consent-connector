<?php
/**
 * Security hardening: HTTP -> HTTPS redirect and a fixed set of security headers.
 *
 * Three modes (Settings -> AI Privacy Center -> Security hardening):
 *   - "remote" (default): follow the "Harden my site" switch in the AI Privacy
 *     Center dashboard. The plugin checks it every 10 minutes via WP-Cron.
 *   - "on":  always apply, set here in WordPress. Free, no account plan needed.
 *   - "off": never apply, whatever the dashboard says.
 *
 * The header VALUES are fixed in this file. The platform only sends booleans
 * (enabled, hsts), so it can never inject an arbitrary header into the site.
 * Keep the values identical to HARDENING_HEADERS in
 * packages/shared/src/security-fix-guides.ts.
 *
 * @package PureGrace_Consent_Connector
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

define( 'PGCC_HARDEN_HSTS', 'max-age=31536000' );
define( 'PGCC_HARDEN_CSP', "upgrade-insecure-requests; frame-ancestors 'self'; base-uri 'self'; object-src 'none'" );
define( 'PGCC_HARDEN_XFO', 'SAMEORIGIN' );
define( 'PGCC_HARDEN_XCTO', 'nosniff' );
define( 'PGCC_HARDEN_REFERRER', 'strict-origin-when-cross-origin' );
define( 'PGCC_HARDEN_PERMISSIONS', 'camera=(), microphone=(), geolocation=(), usb=()' );
define( 'PGCC_HARDEN_CRON_HOOK', 'pgcc_refresh_hardening' );

/** 'remote' | 'on' | 'off' */
function pgcc_hardening_mode() {
    $mode = get_option( 'pgcc_hardening_mode', 'remote' );
    return in_array( $mode, array( 'remote', 'on', 'off' ), true ) ? $mode : 'remote';
}

function pgcc_sanitize_hardening_mode( $value ) {
    return in_array( $value, array( 'remote', 'on', 'off' ), true ) ? $value : 'remote';
}

/**
 * What to apply right now: array( 'enabled' => bool, 'hsts' => bool ).
 */
function pgcc_hardening_effective() {
    $mode = pgcc_hardening_mode();
    if ( 'off' === $mode ) {
        return array( 'enabled' => false, 'hsts' => false );
    }
    if ( 'on' === $mode ) {
        return array( 'enabled' => true, 'hsts' => ( '1' === get_option( 'pgcc_hardening_hsts', '' ) ) );
    }
    $state = get_option( 'pgcc_hardening_state', array() );
    if ( ! is_array( $state ) || '' === get_option( 'pgcc_widget_key', '' ) ) {
        return array( 'enabled' => false, 'hsts' => false );
    }
    $enabled = ! empty( $state['enabled'] );
    return array( 'enabled' => $enabled, 'hsts' => $enabled && ! empty( $state['hsts'] ) );
}

/** True when the visitor's connection is HTTPS, including behind a proxy or CDN. */
function pgcc_request_is_https() {
    if ( is_ssl() ) {
        return true;
    }
    $xfp = isset( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) ) ) : '';
    if ( '' !== $xfp && false !== strpos( $xfp, 'https' ) ) {
        return true;
    }
    if ( isset( $_SERVER['HTTP_X_FORWARDED_SSL'] ) && 'on' === strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_FORWARDED_SSL'] ) ) ) ) {
        return true;
    }
    if ( isset( $_SERVER['HTTP_CF_VISITOR'] ) && false !== strpos( sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_VISITOR'] ) ), 'https' ) ) {
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Refresh from the platform (WP-Cron, every 10 minutes, "remote" mode only).
// ---------------------------------------------------------------------------

add_filter( 'cron_schedules', 'pgcc_hardening_cron_schedule' );
function pgcc_hardening_cron_schedule( $schedules ) {
    if ( ! isset( $schedules['pgcc_ten_minutes'] ) ) {
        $schedules['pgcc_ten_minutes'] = array(
            'interval' => 10 * MINUTE_IN_SECONDS,
            'display'  => 'Every 10 minutes (AI Privacy Center)',
        );
    }
    return $schedules;
}

add_action( 'init', 'pgcc_hardening_schedule' );
function pgcc_hardening_schedule() {
    $want = ( 'remote' === pgcc_hardening_mode() && '' !== get_option( 'pgcc_widget_key', '' ) );
    $next = wp_next_scheduled( PGCC_HARDEN_CRON_HOOK );
    if ( $want && ! $next ) {
        wp_schedule_event( time() + 30, 'pgcc_ten_minutes', PGCC_HARDEN_CRON_HOOK );
    } elseif ( ! $want && $next ) {
        wp_clear_scheduled_hook( PGCC_HARDEN_CRON_HOOK );
    }
}

add_action( PGCC_HARDEN_CRON_HOOK, 'pgcc_refresh_hardening' );
/**
 * Fetch the dashboard switch. On any failure the last known state is kept.
 *
 * @return bool True when the platform answered.
 */
function pgcc_refresh_hardening() {
    $key = get_option( 'pgcc_widget_key', '' );
    if ( '' === $key || 'remote' !== pgcc_hardening_mode() ) {
        return false;
    }
    $platform = rtrim( get_option( 'pgcc_platform_url', PGCC_DEFAULT_PLATFORM_URL ), '/' );
    $resp     = wp_remote_get(
        $platform . '/api/v1/widget/' . rawurlencode( $key ) . '/hardening?v=' . rawurlencode( PGCC_VERSION ),
        array(
            'timeout' => 5,
            'headers' => array( 'Accept' => 'application/json' ),
        )
    );
    if ( is_wp_error( $resp ) || 200 !== (int) wp_remote_retrieve_response_code( $resp ) ) {
        return false;
    }
    $data = json_decode( wp_remote_retrieve_body( $resp ), true );
    if ( ! is_array( $data ) || ! array_key_exists( 'enabled', $data ) ) {
        return false;
    }
    $before = pgcc_hardening_effective();
    update_option(
        'pgcc_hardening_state',
        array(
            'enabled'    => (bool) $data['enabled'],
            'hsts'       => ! empty( $data['hsts'] ),
            'fetched_at' => time(),
        ),
        false
    );
    $after = pgcc_hardening_effective();
    if ( $before['enabled'] !== $after['enabled'] || $before['hsts'] !== $after['hsts'] ) {
        pgcc_hardening_purge_caches();
    }
    return true;
}

// Re-check right away when the key or mode changes, and on upgrade.
add_action( 'update_option_pgcc_widget_key', 'pgcc_refresh_hardening', 20, 0 );
add_action( 'add_option_pgcc_widget_key', 'pgcc_refresh_hardening', 20, 0 );
add_action( 'update_option_pgcc_hardening_mode', 'pgcc_refresh_hardening', 20, 0 );
add_action( 'admin_init', 'pgcc_hardening_refresh_on_upgrade' );
function pgcc_hardening_refresh_on_upgrade() {
    if ( get_option( 'pgcc_hardening_checked_version', '' ) !== PGCC_VERSION ) {
        update_option( 'pgcc_hardening_checked_version', PGCC_VERSION, false );
        pgcc_refresh_hardening();
    }
}

// ---------------------------------------------------------------------------
// Apply.
// ---------------------------------------------------------------------------

/** Permanent redirect of front-end HTTP requests to HTTPS (admin, login, REST, cron untouched). */
add_action( 'template_redirect', 'pgcc_hardening_redirect', 0 );
function pgcc_hardening_redirect() {
    $eff = pgcc_hardening_effective();
    if ( empty( $eff['enabled'] ) || pgcc_request_is_https() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
        return;
    }
    if ( 0 !== strpos( (string) home_url(), 'https://' ) ) {
        return; // Site isn't configured for HTTPS: never redirect.
    }
    // The site's own host (from its settings), never the request's Host header,
    // so an unusual Host header cannot send a visitor somewhere else.
    $target = pgcc_hardening_https_target( (string) home_url(), isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/' );
    if ( '' === $target ) {
        return;
    }
    wp_safe_redirect( $target, 301, 'PureGrace Consent Connector' );
    exit;
}

/**
 * https:// URL for a request path on this site: host (and port) from the
 * site's home URL, path from the request. '' if the home URL has no host.
 */
function pgcc_hardening_https_target( $home_url, $request_uri ) {
    $host = wp_parse_url( $home_url, PHP_URL_HOST );
    if ( ! is_string( $host ) || '' === $host ) {
        return '';
    }
    $port = wp_parse_url( $home_url, PHP_URL_PORT );
    $path = '/' . ltrim( (string) $request_uri, '/' );
    return 'https://' . $host . ( $port ? ':' . (int) $port : '' ) . $path;
}

add_action( 'send_headers', 'pgcc_hardening_headers', 99 );
function pgcc_hardening_headers() {
    $eff = pgcc_hardening_effective();
    if ( empty( $eff['enabled'] ) || headers_sent() ) {
        return;
    }
    if ( function_exists( 'header_remove' ) ) {
        header_remove( 'X-Powered-By' );
    }
    if ( ! empty( $eff['hsts'] ) && pgcc_request_is_https() ) {
        header( 'Strict-Transport-Security: ' . PGCC_HARDEN_HSTS );
    }
    header( 'Content-Security-Policy: ' . PGCC_HARDEN_CSP );
    header( 'X-Frame-Options: ' . PGCC_HARDEN_XFO );
    header( 'X-Content-Type-Options: ' . PGCC_HARDEN_XCTO );
    header( 'Referrer-Policy: ' . PGCC_HARDEN_REFERRER, true );
    header( 'Permissions-Policy: ' . PGCC_HARDEN_PERMISSIONS );
}

/** Hide the WordPress version from the generator meta tag and feeds. */
add_action( 'init', 'pgcc_hardening_hide_version' );
function pgcc_hardening_hide_version() {
    $eff = pgcc_hardening_effective();
    if ( empty( $eff['enabled'] ) ) {
        return;
    }
    remove_action( 'wp_head', 'wp_generator' );
    add_filter( 'the_generator', '__return_empty_string' );
}

/**
 * 1.13: strip EVERY <meta name="generator"> from <head>, not just WordPress's.
 * Site Kit, WooCommerce, Elementor, Slider Revolution and others print their
 * own, usually with a version number. Buffers wp_head output only.
 */
add_action( 'wp_head', 'pgcc_hardening_head_buffer_start', -9999 );
add_action( 'wp_head', 'pgcc_hardening_head_buffer_end', PHP_INT_MAX );
function pgcc_hardening_head_buffer_start() {
    $eff = pgcc_hardening_effective();
    if ( empty( $eff['enabled'] ) ) {
        return;
    }
    $GLOBALS['pgcc_head_buffering'] = true;
    ob_start();
}
function pgcc_hardening_head_buffer_end() {
    if ( empty( $GLOBALS['pgcc_head_buffering'] ) ) {
        return;
    }
    $GLOBALS['pgcc_head_buffering'] = false;
    echo pgcc_hardening_strip_generators( (string) ob_get_clean() ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- the site's own head markup, only tags removed.
}
/** Remove generator meta tags. Pure; unit-tested. */
function pgcc_hardening_strip_generators( $html ) {
    return (string) preg_replace( '/<meta\s+[^>]*name\s*=\s*["\']generator["\'][^>]*>\s*/i', '', $html );
}

// ---------------------------------------------------------------------------
// 1.13: Secure + SameSite on the site's own cookies (front end, HTTPS only).
// ---------------------------------------------------------------------------

add_action( 'init', 'pgcc_hardening_cookie_flags_register', 1 );
function pgcc_hardening_cookie_flags_register() {
    $eff = pgcc_hardening_effective();
    if ( empty( $eff['enabled'] ) || is_admin() || ! pgcc_request_is_https() || ! function_exists( 'header_register_callback' ) ) {
        return;
    }
    if ( defined( 'DOING_CRON' ) && DOING_CRON ) {
        return;
    }
    header_register_callback( 'pgcc_hardening_rewrite_cookie_headers' );
}
function pgcc_hardening_rewrite_cookie_headers() {
    $cookies = array();
    foreach ( headers_list() as $h ) {
        if ( 0 === stripos( $h, 'Set-Cookie:' ) ) {
            $cookies[] = trim( substr( $h, strlen( 'Set-Cookie:' ) ) );
        }
    }
    if ( empty( $cookies ) ) {
        return;
    }
    header_remove( 'Set-Cookie' );
    foreach ( $cookies as $c ) {
        header( 'Set-Cookie: ' . pgcc_hardening_secure_cookie( $c ), false );
    }
}
/** Add "; Secure" and "; SameSite=Lax" when missing. Never changes an explicit SameSite. Pure; unit-tested. */
function pgcc_hardening_secure_cookie( $cookie ) {
    $out = rtrim( (string) $cookie, "; \t" );
    if ( ! preg_match( '/;\s*secure\s*(;|$)/i', $out ) ) {
        $out .= '; Secure';
    }
    if ( ! preg_match( '/;\s*samesite\s*=/i', $out ) ) {
        $out .= '; SameSite=Lax';
    }
    return $out;
}

// ---------------------------------------------------------------------------
// 1.13: http:// links to THIS site rewritten to https:// (front-end HTML only).
// Third-party http:// resources are left alone (the CSP's
// upgrade-insecure-requests already upgrades them in browsers).
// ---------------------------------------------------------------------------

add_action( 'template_redirect', 'pgcc_hardening_mixed_content_start', 1 );
function pgcc_hardening_mixed_content_start() {
    $eff = pgcc_hardening_effective();
    if ( empty( $eff['enabled'] ) || ! pgcc_request_is_https() || is_feed() || is_admin() ) {
        return;
    }
    if ( ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() ) ) {
        return;
    }
    if ( 0 !== strpos( (string) home_url(), 'https://' ) ) {
        return;
    }
    ob_start( 'pgcc_hardening_mixed_content_filter' );
}
function pgcc_hardening_mixed_content_filter( $html ) {
    foreach ( headers_list() as $h ) {
        if ( 0 === stripos( $h, 'Content-Type:' ) && false === stripos( $h, 'html' ) ) {
            return $html; // Not an HTML response.
        }
    }
    $host = wp_parse_url( home_url(), PHP_URL_HOST );
    return pgcc_hardening_upgrade_own_urls( $html, (string) $host );
}
/** Rewrite http:// URLs for the site's own host (and its www./bare twin) to https://. Pure; unit-tested. */
function pgcc_hardening_upgrade_own_urls( $html, $host ) {
    $host = strtolower( trim( (string) $host ) );
    if ( '' === $host || '' === (string) $html ) {
        return $html;
    }
    $bare  = preg_replace( '/^www\./', '', $host );
    $hosts = array_unique( array( $host, $bare, 'www.' . $bare ) );
    $alt   = implode( '|', array_map( 'preg_quote', $hosts ) );
    // http://host or http:\/\/host (JSON-escaped inside inline scripts), only when the host ends there.
    return (string) preg_replace( '#http:(\\\\?/\\\\?/)(' . $alt . ')(?=[/:"\'\s?\#\\\\]|$)#i', 'https:$1$2', $html );
}

// ---------------------------------------------------------------------------
// 1.13: purge page caches when hardening changes, so visitors (and the next
// scan) get the new headers instead of a cached copy. Every call is guarded:
// only caches that are actually installed are touched.
// ---------------------------------------------------------------------------

add_action( 'update_option_pgcc_hardening_hsts', 'pgcc_hardening_purge_caches', 20, 0 );
add_action( 'update_option_pgcc_hardening_mode', 'pgcc_hardening_purge_caches', 30, 0 );
function pgcc_hardening_purge_caches() {
    $done = array();
    if ( function_exists( 'rocket_clean_domain' ) ) { rocket_clean_domain(); $done[] = 'WP Rocket'; }
    if ( function_exists( 'w3tc_flush_all' ) ) { w3tc_flush_all(); $done[] = 'W3 Total Cache'; }
    if ( function_exists( 'wp_cache_clear_cache' ) ) { wp_cache_clear_cache(); $done[] = 'WP Super Cache'; }
    if ( function_exists( 'sg_cachepress_purge_cache' ) ) { sg_cachepress_purge_cache(); $done[] = 'SiteGround'; }
    if ( class_exists( 'WpFastestCache' ) && isset( $GLOBALS['wp_fastest_cache'] ) && method_exists( $GLOBALS['wp_fastest_cache'], 'deleteCache' ) ) { $GLOBALS['wp_fastest_cache']->deleteCache( true ); $done[] = 'WP Fastest Cache'; }
    if ( class_exists( 'WpeCommon' ) ) {
        if ( method_exists( 'WpeCommon', 'purge_memcached' ) ) { WpeCommon::purge_memcached(); }
        if ( method_exists( 'WpeCommon', 'purge_varnish_cache' ) ) { WpeCommon::purge_varnish_cache(); }
        $done[] = 'WP Engine';
    }
    if ( has_action( 'litespeed_purge_all' ) || defined( 'LSCWP_V' ) ) { do_action( 'litespeed_purge_all' ); $done[] = 'LiteSpeed'; }
    if ( defined( 'BREEZE_VERSION' ) ) { do_action( 'breeze_clear_all_cache' ); $done[] = 'Breeze'; }
    if ( defined( 'WPHB_VERSION' ) ) { do_action( 'wphb_clear_page_cache' ); $done[] = 'Hummingbird'; }
    if ( defined( 'NGINX_HELPER_BASEPATH' ) || has_action( 'rt_nginx_helper_purge_all' ) ) { do_action( 'rt_nginx_helper_purge_all' ); $done[] = 'Nginx Helper'; }
    if ( class_exists( 'autoptimizeCache' ) && method_exists( 'autoptimizeCache', 'clearall' ) ) { autoptimizeCache::clearall(); $done[] = 'Autoptimize'; }
    // Generic hook so hosts and other plugins can listen.
    do_action( 'pgcc_hardening_caches_purged', $done );
    update_option( 'pgcc_hardening_last_purge', array( 'at' => time(), 'caches' => $done ), false );
    return $done;
}

/** Stop the refresh job when the plugin is deactivated. */
function pgcc_hardening_deactivate() {
    wp_clear_scheduled_hook( PGCC_HARDEN_CRON_HOOK );
}
