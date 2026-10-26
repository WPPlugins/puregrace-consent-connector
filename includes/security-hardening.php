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
    update_option(
        'pgcc_hardening_state',
        array(
            'enabled'    => (bool) $data['enabled'],
            'hsts'       => ! empty( $data['hsts'] ),
            'fetched_at' => time(),
        ),
        false
    );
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
    $host = isset( $_SERVER['HTTP_HOST'] ) ? preg_replace( '/[^A-Za-z0-9.\-:]/', '', wp_unslash( $_SERVER['HTTP_HOST'] ) ) : '';
    $uri  = isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : '/';
    if ( '' === $host ) {
        return;
    }
    wp_redirect( 'https://' . $host . $uri, 301, 'PureGrace Consent Connector' ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- same host, scheme change only.
    exit;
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

/** Stop the refresh job when the plugin is deactivated. */
function pgcc_hardening_deactivate() {
    wp_clear_scheduled_hook( PGCC_HARDEN_CRON_HOOK );
}
