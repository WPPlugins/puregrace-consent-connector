<?php
/**
 * PureGrace Consent Connector — Scan Key provisioning (1.10.0).
 *
 * Lets the AI Privacy Center platform install the site's Scan Key itself, over
 * the authenticated WordPress connection the site owner already set up in the
 * dashboard (an application password). The owner no longer copies the key by
 * hand, and the key is never shown in the dashboard.
 *
 *   GET  /wp-json/pgcc/v1/scan-key   → { success, set, last4, source, updated_at }
 *   POST /wp-json/pgcc/v1/scan-key   { key: "sk_…" } → { success, last4 }
 *
 * Both require `manage_options` (an Administrator), the same capability as the
 * Settings page that holds this option. GET never returns the full key — only
 * whether one is set and its last four characters, so the platform can confirm
 * the key it installed is the one in place.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/** True for a well-formed Scan Key: sk_ followed by 32 lowercase hex characters. */
function pgcc_scan_key_is_valid( $key ) {
    return is_string( $key ) && 1 === preg_match( '/^sk_[a-f0-9]{32}$/', $key );
}

/** Last four characters of a key, or '' when there is none. */
function pgcc_scan_key_last4( $key ) {
    return ( is_string( $key ) && strlen( $key ) >= 4 ) ? substr( $key, -4 ) : '';
}

if ( function_exists( 'add_action' ) ) {
    add_action( 'rest_api_init', 'pgcc_scan_key_register_endpoint' );
}

function pgcc_scan_key_register_endpoint() {
    $perm = function () { return current_user_can( 'manage_options' ); };
    register_rest_route( 'pgcc/v1', '/scan-key', array(
        array(
            'methods'             => 'GET',
            'callback'            => 'pgcc_scan_key_status',
            'permission_callback' => $perm,
        ),
        array(
            'methods'             => 'POST',
            'callback'            => 'pgcc_scan_key_set',
            'permission_callback' => $perm,
            'args'                => array(
                'key' => array(
                    'required' => true,
                    'type'     => 'string',
                ),
            ),
        ),
    ) );
}

function pgcc_scan_key_status() {
    $key = (string) get_option( 'pgcc_scan_key', '' );
    return rest_ensure_response( array(
        'success'    => true,
        'set'        => '' !== $key,
        'last4'      => pgcc_scan_key_last4( $key ),
        'source'     => (string) get_option( 'pgcc_scan_key_source', '' ),
        'updated_at' => (string) get_option( 'pgcc_scan_key_updated_at', '' ),
    ) );
}

function pgcc_scan_key_set( $request ) {
    $key = trim( (string) $request->get_param( 'key' ) );
    if ( ! pgcc_scan_key_is_valid( $key ) ) {
        return new WP_Error( 'pgcc_invalid_scan_key', 'Scan key must be sk_ followed by 32 hex characters.', array( 'status' => 400 ) );
    }
    update_option( 'pgcc_scan_key', $key );
    // Saved after update_option: the settings sanitizer marks any change as
    // 'manual', and this install is the platform's, not the owner's.
    update_option( 'pgcc_scan_key_source', 'platform' );
    update_option( 'pgcc_scan_key_updated_at', gmdate( 'c' ) );
    if ( get_option( 'pgcc_scan_key', '' ) !== $key ) {
        return new WP_Error( 'pgcc_scan_key_not_saved', 'The Scan Key could not be saved.', array( 'status' => 500 ) );
    }
    return rest_ensure_response( array( 'success' => true, 'last4' => pgcc_scan_key_last4( $key ) ) );
}
