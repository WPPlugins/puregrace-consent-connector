<?php
/**
 * PureGrace Consent Connector — GraceGuard by AI Privacy Center (1.12.0).
 *
 * The paid add-on layer on top of the free spam basics. Only runs when the
 * site's Site secret key is installed AND GraceGuard is active for the site on
 * the platform (the platform answers 403 otherwise, and we stop asking for an
 * hour). The free basics run first; GraceGuard only sees submissions that
 * passed them.
 *
 * What is sent: the submitted field values, to AI Privacy Center's check
 * endpoint, over HTTPS, authenticated by the Site secret key. They are
 * screened in memory and not stored on the platform — only the verdict and
 * reason codes are. (See the readme's privacy section.)
 *
 * Verdicts:
 *   ALLOW → nothing changes.
 *   HOLD  → the visitor sees the form's normal success message. A copy is
 *           kept in this site's database (table {prefix}pgcc_spam_hold) and
 *           this request's notification emails are held back. "Not spam"
 *           sends the notification later. Comments go to Pending instead, and
 *           Gravity Forms entries to its Spam folder (their own review queues).
 *   SPAM  → handled by the form plugin's own spam mechanism, as in 1.11.0,
 *           and a copy is kept so a wrongly caught lead can still be released.
 *
 * Fail open: no key, no answer, a timeout or any error → ALLOW. A platform
 * problem must never cost a site its leads.
 *
 * Held copies are deleted after 30 days.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

define( 'PGCC_GG_DB_VERSION', '1' );
define( 'PGCC_GG_HOLD_DAYS', 30 );
define( 'PGCC_GG_TIMEOUT', 6 );
define( 'PGCC_GG_PURGE_HOOK', 'pgcc_gg_purge' );

// ---- Storage -----------------------------------------------------------------

function pgcc_gg_table() {
    global $wpdb;
    return $wpdb->prefix . 'pgcc_spam_hold';
}

if ( function_exists( 'add_action' ) ) {
    add_action( 'plugins_loaded', 'pgcc_gg_maybe_install' );
}

function pgcc_gg_maybe_install() {
    if ( PGCC_GG_DB_VERSION === get_option( 'pgcc_gg_db_version', '' ) ) {
        return;
    }
    global $wpdb;
    $table   = pgcc_gg_table();
    $charset = $wpdb->get_charset_collate();
    // dbDelta format: two spaces before PRIMARY KEY, one column per line.
    $sql = "CREATE TABLE $table (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  created_at datetime NOT NULL,
  status varchar(16) NOT NULL DEFAULT 'held',
  form_plugin varchar(32) NOT NULL,
  form_id varchar(120) NOT NULL DEFAULT '',
  verdict varchar(8) NOT NULL,
  reasons text NULL,
  check_id varchar(64) NOT NULL DEFAULT '',
  sender_email varchar(320) NOT NULL DEFAULT '',
  notify_to text NULL,
  payload longtext NOT NULL,
  released_at datetime NULL,
  PRIMARY KEY  (id),
  KEY status_created (status,created_at)
) $charset;";
    require_once ABSPATH . 'wp-admin/includes/upgrade.php';
    dbDelta( $sql );
    update_option( 'pgcc_gg_db_version', PGCC_GG_DB_VERSION, false );
}

// Daily purge of copies older than 30 days.
if ( function_exists( 'add_action' ) ) {
    add_action( 'init', 'pgcc_gg_schedule_purge' );
    add_action( PGCC_GG_PURGE_HOOK, 'pgcc_gg_purge' );
}

function pgcc_gg_schedule_purge() {
    if ( ! wp_next_scheduled( PGCC_GG_PURGE_HOOK ) ) {
        wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', PGCC_GG_PURGE_HOOK );
    }
}

function pgcc_gg_purge() {
    global $wpdb;
    $cutoff = gmdate( 'Y-m-d H:i:s', time() - PGCC_GG_HOLD_DAYS * DAY_IN_SECONDS );
    // phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a fixed suffix (pgcc_gg_table()); every value goes through $wpdb->prepare().
    $wpdb->query( $wpdb->prepare( 'DELETE FROM ' . pgcc_gg_table() . ' WHERE created_at < %s', $cutoff ) );
    // phpcs:enable
}

/** Called from the plugin's deactivation hook. */
function pgcc_gg_deactivate() {
    wp_clear_scheduled_hook( PGCC_GG_PURGE_HOOK );
}

// ---- Payload extraction ----------------------------------------------------------

/** Field names that are never visitor content (form-plugin plumbing, CAPTCHA tokens). */
function pgcc_gg_skip_key( $leaf ) {
    if ( 0 === strpos( $leaf, 'pgcc_' ) || 0 === strpos( $leaf, '_' ) ) {
        return true;
    }
    return in_array( $leaf, array(
        'action', 'nonce', 'token', 'submit', 'redirect_to', 'referer_title', 'queried_id', 'post_id', 'form_id', 'id',
        'page_url', 'g-recaptcha-response', 'h-captcha-response', 'cf-turnstile-response',
    ), true );
}

/** Flatten nested POST-style data to "path" => "string", skipping our own and technical fields. */
function pgcc_gg_flatten( $data, $prefix = '' ) {
    $out = array();
    if ( ! is_array( $data ) ) {
        return $out;
    }
    foreach ( $data as $k => $v ) {
        $key  = '' === $prefix ? (string) $k : $prefix . '[' . $k . ']';
        $leaf = strtolower( (string) $k );
        if ( pgcc_gg_skip_key( $leaf ) ) {
            continue;
        }
        if ( is_array( $v ) ) {
            $is_list = array_keys( $v ) === range( 0, count( $v ) - 1 );
            $scalars = count( array_filter( $v, 'is_scalar' ) ) === count( $v );
            if ( $v && $is_list && $scalars ) {
                $out[ $key ] = substr( implode( ', ', array_map( 'strval', wp_unslash( $v ) ) ), 0, 5000 );
            } else {
                $out += pgcc_gg_flatten( $v, $key );
            }
        } elseif ( is_scalar( $v ) && '' !== trim( (string) $v ) ) {
            $out[ $key ] = substr( wp_unslash( (string) $v ), 0, 5000 );
        }
    }
    return $out;
}

/**
 * Turn submitted fields into the check payload: { message, email, name, fields }.
 * Best effort across form plugins: email = first email-looking value (a key
 * containing "email" wins); name = a "name" key; message = a message/comment/
 * body-like key, else the longest value. Everything else goes in fields (≤ 40).
 */
function pgcc_gg_payload( $flat ) {
    $email_re = '/^[^@\s]+@[^@\s]+\.[^@\s]+$/';
    $email    = '';
    $name     = '';
    $msg_key  = '';
    foreach ( $flat as $k => $v ) {
        $lk = strtolower( (string) $k );
        if ( '' === $email && false !== strpos( $lk, 'email' ) && preg_match( $email_re, trim( $v ) ) ) {
            $email = trim( $v );
        }
        if ( '' === $name && preg_match( '/name/', $lk ) && ! preg_match( '/user_?name|file_?name|company|business/', $lk ) ) {
            $name = $v;
        }
        if ( '' === $msg_key && preg_match( '/message|comment|body|details|enquiry|inquiry|question|description|notes?\b/', $lk ) ) {
            $msg_key = (string) $k;
        }
    }
    if ( '' === $email ) {
        foreach ( $flat as $v ) {
            if ( preg_match( $email_re, trim( $v ) ) ) {
                $email = trim( $v );
                break;
            }
        }
    }
    if ( '' === $msg_key ) {
        $longest = 0;
        foreach ( $flat as $k => $v ) {
            if ( strlen( $v ) > $longest && trim( $v ) !== $email && $v !== $name ) {
                $longest = strlen( $v );
                $msg_key = (string) $k;
            }
        }
    }
    $fields = array();
    foreach ( $flat as $k => $v ) {
        if ( (string) $k === $msg_key || trim( $v ) === $email || ( '' !== $name && $v === $name ) ) {
            continue;
        }
        if ( count( $fields ) >= 40 ) {
            break;
        }
        $fields[ substr( (string) $k, 0, 200 ) ] = $v;
    }
    $p = array(
        'message' => '' !== $msg_key && isset( $flat[ $msg_key ] ) ? $flat[ $msg_key ] : '',
        'fields'  => (object) $fields,
    );
    if ( '' !== $email ) {
        $p['email'] = substr( $email, 0, 320 );
    }
    if ( '' !== $name ) {
        $p['name'] = substr( $name, 0, 300 );
    }
    return $p;
}

// ---- Allowlist (senders released with "Not spam") ------------------------------

function pgcc_gg_allowlisted( $email ) {
    $email = strtolower( trim( (string) $email ) );
    if ( '' === $email ) {
        return false;
    }
    $list = get_option( 'pgcc_gg_allowlist', array() );
    return is_array( $list ) && in_array( $email, $list, true );
}

function pgcc_gg_allowlist_add( $email ) {
    $email = strtolower( trim( (string) $email ) );
    if ( '' === $email ) {
        return;
    }
    $list = get_option( 'pgcc_gg_allowlist', array() );
    $list = is_array( $list ) ? $list : array();
    if ( ! in_array( $email, $list, true ) ) {
        $list[] = $email;
        update_option( 'pgcc_gg_allowlist', array_slice( $list, -1000 ), false );
    }
}

// ---- The check -------------------------------------------------------------------

/** Whether GraceGuard answered as active recently (for the settings page). */
function pgcc_gg_active() {
    return '1' === (string) get_option( 'pgcc_gg_active', '0' );
}

/**
 * Ask the platform. Returns array( verdict, reasons, check_id ) or null for
 * "not active / no answer" — callers treat null as ALLOW (fail open).
 */
function pgcc_gg_call( $slug, $form_id, $payload ) {
    $key = (string) get_option( 'pgcc_scan_key', '' );
    if ( ! preg_match( '/^sk_[a-f0-9]{32}$/i', $key ) || get_transient( 'pgcc_gg_off' ) ) {
        return null;
    }
    if ( isset( $payload['email'] ) && pgcc_gg_allowlisted( $payload['email'] ) ) {
        return null;
    }
    $default  = defined( 'PGCC_DEFAULT_PLATFORM_URL' ) ? PGCC_DEFAULT_PLATFORM_URL : '';
    $platform = rtrim( (string) get_option( 'pgcc_platform_url', $default ), '/' );
    if ( '' === $platform ) {
        return null;
    }
    $body = $payload + array(
        'source'     => 'wordpress',
        'formPlugin' => $slug,
        'formId'     => substr( (string) $form_id, 0, 120 ),
    );
    // Known-bad networks: checked HERE against the list the platform serves;
    // only yes/no is sent, never the visitor's IP address.
    $listed = pgcc_gg_visitor_listed( $platform, $key );
    if ( null !== $listed ) {
        $body['ipListed'] = $listed;
    }
    // Country, for the site's country rules: only when the site's CDN reports it.
    $country = pgcc_gg_visitor_country();
    if ( '' !== $country ) {
        $body['country'] = $country;
    }
    // Times GraceGuard couldn't be reached since the last successful check
    // (we failed open). Reported once, then reset, for outage monitoring.
    $failed = (int) get_option( 'pgcc_gg_failopen', 0 );
    if ( $failed > 0 ) {
        $body['failOpen'] = min( $failed, 100000 );
    }
    $resp = wp_remote_post( $platform . '/api/v1/spam/check', array(
        'timeout' => PGCC_GG_TIMEOUT,
        'headers' => array(
            'Content-Type' => 'application/json',
            'Accept'       => 'application/json',
            'X-Site-Key'   => $key,
        ),
        'body'    => wp_json_encode( $body ),
    ) );
    if ( is_wp_error( $resp ) ) {
        pgcc_gg_note_failopen( $failed );
        return null;
    }
    $code = (int) wp_remote_retrieve_response_code( $resp );
    if ( $code >= 500 || 0 === $code ) {
        pgcc_gg_note_failopen( $failed );
        return null;
    }
    $data = json_decode( (string) wp_remote_retrieve_body( $resp ), true );
    if ( 403 === $code && is_array( $data ) && array_key_exists( 'entitled', $data ) && false === $data['entitled'] ) {
        set_transient( 'pgcc_gg_off', 1, HOUR_IN_SECONDS );
        update_option( 'pgcc_gg_active', '0', false );
        return null;
    }
    $verdict = is_array( $data ) && isset( $data['verdict'] ) ? $data['verdict'] : '';
    if ( 200 !== $code || ! in_array( $verdict, array( 'ALLOW', 'HOLD', 'SPAM' ), true ) ) {
        return null;
    }
    update_option( 'pgcc_gg_active', '1', false );
    if ( $failed > 0 ) {
        update_option( 'pgcc_gg_failopen', 0, false );
    }
    return array(
        'verdict'  => $verdict,
        'reasons'  => isset( $data['reasons'] ) && is_array( $data['reasons'] ) ? array_map( 'strval', $data['reasons'] ) : array(),
        'check_id' => isset( $data['checkId'] ) ? substr( (string) $data['checkId'], 0, 64 ) : '',
    );
}

// ---- Known-bad network list (checked locally) --------------------------------

/**
 * The visitor's IP as this server sees it. REMOTE_ADDR only by default: forwarded
 * headers can be forged by the visitor. Sites behind a trusted proxy can supply
 * the real address with the `pgcc_gg_visitor_ip` filter.
 */
function pgcc_gg_visitor_ip() {
    $ip = isset( $_SERVER['REMOTE_ADDR'] ) ? (string) wp_unslash( $_SERVER['REMOTE_ADDR'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
    $ip = (string) apply_filters( 'pgcc_gg_visitor_ip', $ip );
    return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '';
}

/** Two-letter country code from Cloudflare's CF-IPCountry header, or ''. Filterable. */
function pgcc_gg_visitor_country() {
    $c = isset( $_SERVER['HTTP_CF_IPCOUNTRY'] ) ? strtoupper( (string) wp_unslash( $_SERVER['HTTP_CF_IPCOUNTRY'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
    $c = strtoupper( (string) apply_filters( 'pgcc_gg_visitor_country', $c ) );
    return ( preg_match( '/^[A-Z]{2}$/', $c ) && 'XX' !== $c && 'T1' !== $c ) ? $c : '';
}

/**
 * The bad-network list (array of CIDR strings), cached for a day. Fetched at most
 * once an hour after a failure. Returns null when no list is available.
 */
function pgcc_gg_ip_list( $platform, $key ) {
    $cached = get_option( 'pgcc_gg_iplist', null );
    $fresh  = is_array( $cached ) && isset( $cached['at'], $cached['cidrs'] ) && ( time() - (int) $cached['at'] ) < DAY_IN_SECONDS;
    if ( $fresh || get_transient( 'pgcc_gg_iplist_wait' ) ) {
        return is_array( $cached ) && isset( $cached['cidrs'] ) ? $cached['cidrs'] : null;
    }
    set_transient( 'pgcc_gg_iplist_wait', 1, HOUR_IN_SECONDS );
    $resp = wp_remote_get( $platform . '/api/v1/spam/ip-list', array(
        'timeout' => 4,
        'headers' => array( 'Accept' => 'application/json', 'X-Site-Key' => $key ),
    ) );
    if ( is_wp_error( $resp ) || 200 !== (int) wp_remote_retrieve_response_code( $resp ) ) {
        return is_array( $cached ) && isset( $cached['cidrs'] ) ? $cached['cidrs'] : null;
    }
    $data = json_decode( (string) wp_remote_retrieve_body( $resp ), true );
    if ( ! is_array( $data ) || ! isset( $data['cidrs'] ) || ! is_array( $data['cidrs'] ) ) {
        return is_array( $cached ) && isset( $cached['cidrs'] ) ? $cached['cidrs'] : null;
    }
    $cidrs = array_values( array_filter( array_map( 'strval', array_slice( $data['cidrs'], 0, 50000 ) ) ) );
    update_option( 'pgcc_gg_iplist', array( 'at' => time(), 'version' => isset( $data['version'] ) ? (string) $data['version'] : '', 'cidrs' => $cidrs ), false );
    delete_transient( 'pgcc_gg_iplist_wait' );
    return $cidrs;
}

/** True/false when a list is available, null otherwise (then nothing is sent). */
function pgcc_gg_visitor_listed( $platform, $key ) {
    $ip = pgcc_gg_visitor_ip();
    if ( '' === $ip ) {
        return null;
    }
    $cidrs = pgcc_gg_ip_list( $platform, $key );
    if ( null === $cidrs ) {
        return null;
    }
    return pgcc_gg_ip_in_cidrs( $ip, $cidrs );
}

/** IPv4/IPv6 CIDR membership using packed addresses. */
function pgcc_gg_ip_in_cidrs( $ip, $cidrs ) {
    $addr = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
    if ( false === $addr ) {
        return false;
    }
    foreach ( $cidrs as $cidr ) {
        $parts = explode( '/', (string) $cidr, 2 );
        if ( 2 !== count( $parts ) ) {
            continue;
        }
        $net  = @inet_pton( $parts[0] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
        $bits = (int) $parts[1];
        if ( false === $net || strlen( $net ) !== strlen( $addr ) || $bits < 0 || $bits > 8 * strlen( $net ) ) {
            continue;
        }
        $whole = intdiv( $bits, 8 );
        if ( substr( $addr, 0, $whole ) !== substr( $net, 0, $whole ) ) {
            continue;
        }
        $rest = $bits % 8;
        if ( 0 === $rest ) {
            return true;
        }
        $mask = ( 0xff << ( 8 - $rest ) ) & 0xff;
        if ( ( ord( $addr[ $whole ] ) & $mask ) === ( ord( $net[ $whole ] ) & $mask ) ) {
            return true;
        }
    }
    return false;
}

/** GraceGuard didn't answer (network error / timeout / 5xx): count it for the next report. */
function pgcc_gg_note_failopen( $current ) {
    update_option( 'pgcc_gg_failopen', min( (int) $current + 1, 100000 ), false );
}

/** Keep a copy of a held/spam submission in this site's database. Returns the row id. */
function pgcc_gg_store( $slug, $form_id, $result, $flat, $notify_to ) {
    global $wpdb;
    $payload = pgcc_gg_payload( $flat );
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery
    $wpdb->insert( pgcc_gg_table(), array(
        'created_at'   => gmdate( 'Y-m-d H:i:s' ),
        'status'       => 'SPAM' === $result['verdict'] ? 'spam' : 'held',
        'form_plugin'  => $slug,
        'form_id'      => substr( (string) $form_id, 0, 120 ),
        'verdict'      => $result['verdict'],
        'reasons'      => implode( ',', $result['reasons'] ),
        'check_id'     => $result['check_id'],
        'sender_email' => isset( $payload['email'] ) ? $payload['email'] : '',
        'notify_to'    => (string) $notify_to,
        'payload'      => wp_json_encode( $flat ),
    ) );
    return (int) $wpdb->insert_id;
}

/**
 * Screen one submission. Returns 'ALLOW' | 'HOLD' | 'SPAM'.
 *
 * $raw is the submitted data for the flat-POST form plugins. For comments,
 * pass the already-built field array. For form plugins with no review queue
 * of their own, HOLD and SPAM keep a copy here; HOLD also holds back this
 * request's notification emails so the visitor sees normal success.
 */
function pgcc_gg_screen( $slug, $form_id, $raw, $notify_to = '' ) {
    if ( ! function_exists( 'pgcc_antispam_integration_enabled' ) || ! pgcc_antispam_integration_enabled( $slug ) ) {
        return 'ALLOW';
    }
    if ( function_exists( 'current_user_can' ) && current_user_can( 'edit_posts' ) ) {
        return 'ALLOW'; // Site staff testing their own forms, same as the basics.
    }
    $flat    = pgcc_gg_flatten( $raw );
    $payload = pgcc_gg_payload( $flat );
    // Some hooks run twice for one submission (WordPress applies
    // pre_comment_approved twice per comment). Screen each submission once
    // per request so it is counted, stored and billed once.
    $key  = $slug . '|' . $form_id . '|' . md5( (string) wp_json_encode( $payload ) );
    $memo = pgcc_gg_screen_memo();
    if ( isset( $memo[ $key ] ) ) {
        return $memo[ $key ];
    }
    $verdict = pgcc_gg_screen_once( $slug, $form_id, $flat, $payload, $notify_to );
    pgcc_gg_screen_memo( $key, $verdict );
    return $verdict;
}

/**
 * This request's screening results. ( $key, $verdict ) stores one;
 * ( null, null, true ) clears them (tests only).
 */
function pgcc_gg_screen_memo( $key = null, $verdict = null, $reset = false ) {
    static $memo = array();
    if ( $reset ) {
        $memo = array();
    } elseif ( null !== $key ) {
        $memo[ $key ] = $verdict;
    }
    return $memo;
}

/** One real screening call; see pgcc_gg_screen() for the per-request memo. */
function pgcc_gg_screen_once( $slug, $form_id, $flat, $payload, $notify_to ) {
    $result = pgcc_gg_call( $slug, $form_id, $payload );
    if ( null === $result || 'ALLOW' === $result['verdict'] ) {
        return 'ALLOW';
    }
    // Registration has no message to review: only outright spam acts.
    if ( 'registration' === $slug && 'HOLD' === $result['verdict'] ) {
        return 'ALLOW';
    }
    $native = in_array( $slug, array( 'comments', 'gravityforms', 'registration' ), true );
    if ( ! $native ) {
        pgcc_gg_store( $slug, $form_id, $result, $flat, $notify_to );
        if ( 'HOLD' === $result['verdict'] ) {
            pgcc_gg_hold_mail( true );
        }
    }
    if ( function_exists( 'pgcc_antispam_record' ) ) {
        pgcc_antispam_record( $slug, 'SPAM' === $result['verdict'] ? 'gg_spam' : 'gg_hold' );
    }
    return $result['verdict'];
}

// ---- Holding back this request's notification emails ----------------------------

/** Get/set "hold mail for the rest of this request". */
function pgcc_gg_hold_mail( $set = null ) {
    static $hold = false;
    if ( null !== $set ) {
        $hold = (bool) $set;
    }
    return $hold;
}

/** True while "Not spam" is sending a released message (never suppress that). */
function pgcc_gg_releasing( $set = null ) {
    static $on = false;
    if ( null !== $set ) {
        $on = (bool) $set;
    }
    return $on;
}

if ( function_exists( 'add_filter' ) ) {
    // Core filter (WordPress 5.7+): a non-null return short-circuits wp_mail().
    // We report "sent" so the form plugin shows its normal success message.
    // If a mail plugin replaces wp_mail() entirely, this filter never runs and
    // the email simply goes out as usual — nothing is lost either way.
    add_filter( 'pre_wp_mail', 'pgcc_gg_pre_wp_mail', 5, 2 );
    // Contact Form 7's own switch (WPCF7_Submission::mail()).
    add_filter( 'wpcf7_skip_mail', 'pgcc_gg_cf7_skip_mail', 20, 1 );
}

function pgcc_gg_pre_wp_mail( $return, $atts = array() ) {
    if ( pgcc_gg_hold_mail() && ! pgcc_gg_releasing() ) {
        return true;
    }
    return $return;
}

function pgcc_gg_cf7_skip_mail( $skip ) {
    return pgcc_gg_hold_mail() ? true : $skip;
}

// ---- Release ("Not spam") --------------------------------------------------------

function pgcc_gg_get( $id ) {
    global $wpdb;
    // phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a fixed suffix (pgcc_gg_table()); every value goes through $wpdb->prepare().
    $row = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ' . pgcc_gg_table() . ' WHERE id = %d', (int) $id ), ARRAY_A );
    // phpcs:enable
    return $row;
}

/**
 * Email the held message to the site owner, mark it released and trust the
 * sender from now on. Returns true on success.
 *
 * The email lists every submitted field. It is not the form plugin's own
 * template (that needs the original request), but it goes to the recipient
 * the form would have used when that was known, else the site admin email.
 */
function pgcc_gg_release( $id ) {
    global $wpdb;
    $row = pgcc_gg_get( $id );
    if ( ! is_array( $row ) || ! in_array( $row['status'], array( 'held', 'spam' ), true ) ) {
        return false;
    }
    $fields = json_decode( (string) $row['payload'], true );
    $fields = is_array( $fields ) ? $fields : array();
    $to     = trim( (string) $row['notify_to'] );
    $first  = trim( (string) strtok( $to, ',' ) );
    if ( '' === $to || ! is_email( $first ) ) {
        $to = (string) get_option( 'admin_email' );
    }
    $labels = function_exists( 'pgcc_antispam_integrations' ) ? pgcc_antispam_integrations() : array();
    $form   = isset( $labels[ $row['form_plugin'] ] ) ? $labels[ $row['form_plugin'] ] : $row['form_plugin'];
    $site   = wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES );
    $lines  = array(
        sprintf( 'This message was held by GraceGuard on %s UTC and released by you with "Not spam".', $row['created_at'] ),
        sprintf( 'Form: %s%s', $form, '' !== $row['form_id'] ? ' #' . $row['form_id'] : '' ),
        '',
    );
    foreach ( $fields as $k => $v ) {
        $lines[] = $k . ': ' . $v;
    }
    $headers = array();
    if ( '' !== $row['sender_email'] && is_email( $row['sender_email'] ) ) {
        $headers[] = 'Reply-To: ' . $row['sender_email'];
    }
    pgcc_gg_releasing( true );
    $sent = wp_mail( $to, sprintf( '[%s] Released message from %s', $site, $form ), implode( "\n", $lines ), $headers );
    pgcc_gg_releasing( false );
    if ( ! $sent ) {
        return false;
    }
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery
    $wpdb->update(
        pgcc_gg_table(),
        array( 'status' => 'released', 'released_at' => gmdate( 'Y-m-d H:i:s' ) ),
        array( 'id' => (int) $id )
    );
    pgcc_gg_allowlist_add( $row['sender_email'] );
    do_action( 'pgcc_gg_released', (int) $id, $row );
    return true;
}

function pgcc_gg_delete( $id ) {
    global $wpdb;
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery
    return false !== $wpdb->delete( pgcc_gg_table(), array( 'id' => (int) $id ) );
}

/** Rows awaiting review, newest first. */
function pgcc_gg_list( $limit = 100 ) {
    global $wpdb;
    // phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name is $wpdb->prefix plus a fixed suffix (pgcc_gg_table()); every value goes through $wpdb->prepare().
    $rows = $wpdb->get_results( $wpdb->prepare(
        'SELECT * FROM ' . pgcc_gg_table() . " WHERE status IN ('held','spam') ORDER BY created_at DESC LIMIT %d",
        (int) $limit
    ), ARRAY_A );
    // phpcs:enable
    return is_array( $rows ) ? $rows : array();
}

// ---- REST (for the AI Privacy Center dashboard; Administrators only) -----------

if ( function_exists( 'add_action' ) ) {
    add_action( 'rest_api_init', 'pgcc_gg_register_rest' );
}

function pgcc_gg_rest_permission() {
    return current_user_can( 'manage_options' );
}

function pgcc_gg_rest_held() {
    return rest_ensure_response( array_map( 'pgcc_gg_public_row', pgcc_gg_list() ) );
}

function pgcc_gg_rest_release( $req ) {
    return rest_ensure_response( array( 'released' => pgcc_gg_release( (int) $req['id'] ) ) );
}

/** Delete one held copy (dashboard "Delete" / "Block sender"). Only rows still awaiting review. */
function pgcc_gg_rest_delete( $req ) {
    $row = pgcc_gg_get( (int) $req['id'] );
    if ( ! is_array( $row ) || ! in_array( $row['status'], array( 'held', 'spam' ), true ) ) {
        return rest_ensure_response( array( 'deleted' => false ) );
    }
    return rest_ensure_response( array( 'deleted' => pgcc_gg_delete( (int) $req['id'] ) ) );
}

function pgcc_gg_register_rest() {
    register_rest_route( 'pgcc/v1', '/spam/held', array(
        'methods'             => 'GET',
        'callback'            => 'pgcc_gg_rest_held',
        'permission_callback' => 'pgcc_gg_rest_permission',
    ) );
    register_rest_route( 'pgcc/v1', '/spam/release/(?P<id>\d+)', array(
        'methods'             => 'POST',
        'callback'            => 'pgcc_gg_rest_release',
        'permission_callback' => 'pgcc_gg_rest_permission',
    ) );
    register_rest_route( 'pgcc/v1', '/spam/delete/(?P<id>\d+)', array(
        'methods'             => 'POST',
        'callback'            => 'pgcc_gg_rest_delete',
        'permission_callback' => 'pgcc_gg_rest_permission',
    ) );
}

function pgcc_gg_public_row( $r ) {
    $fields = json_decode( (string) $r['payload'], true );
    return array(
        'id'          => (int) $r['id'],
        'createdAt'   => $r['created_at'],
        'status'      => $r['status'],
        'formPlugin'  => $r['form_plugin'],
        'formId'      => $r['form_id'],
        'verdict'     => $r['verdict'],
        'reasons'     => '' === (string) $r['reasons'] ? array() : explode( ',', $r['reasons'] ),
        'senderEmail' => $r['sender_email'],
        'fields'      => is_array( $fields ) ? $fields : array(),
    );
}

// ---- Admin page: Settings → Held messages ------------------------------------------

if ( function_exists( 'add_action' ) ) {
    add_action( 'admin_menu', 'pgcc_gg_admin_menu' );
    add_action( 'admin_post_pgcc_gg_action', 'pgcc_gg_admin_action' );
}

function pgcc_gg_admin_menu() {
    add_options_page( 'Held messages', 'Held messages', 'manage_options', 'pgcc-held-messages', 'pgcc_gg_admin_page' );
}

function pgcc_gg_admin_action() {
    if ( ! current_user_can( 'manage_options' ) ) {
        wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'puregrace-consent-connector' ) );
    }
    check_admin_referer( 'pgcc_gg_action' );
    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified above.
    $id = isset( $_POST['id'] ) ? (int) $_POST['id'] : 0;
    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified above.
    $do  = isset( $_POST['do'] ) ? sanitize_key( wp_unslash( $_POST['do'] ) ) : '';
    $msg = 'none';
    if ( 'release' === $do ) {
        $msg = pgcc_gg_release( $id ) ? 'released' : 'release_failed';
    } elseif ( 'delete' === $do ) {
        $msg = pgcc_gg_delete( $id ) ? 'deleted' : 'none';
    }
    wp_safe_redirect( add_query_arg( 'pgcc_gg', $msg, admin_url( 'options-general.php?page=pgcc-held-messages' ) ) );
    exit;
}

function pgcc_gg_admin_page() {
    if ( ! current_user_can( 'manage_options' ) ) {
        return;
    }
    $rows   = pgcc_gg_list();
    $labels = pgcc_antispam_integrations();
    // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only.
    $flash = isset( $_GET['pgcc_gg'] ) ? sanitize_key( wp_unslash( $_GET['pgcc_gg'] ) ) : '';
    ?>
    <div class="wrap">
        <h1>Held messages</h1>
        <p>Form submissions GraceGuard held for review or marked as spam. The visitor saw your form&rsquo;s normal
        message. Click <strong>Not spam</strong> to email the message to you and trust that sender from now on.
        Copies are deleted automatically after <?php echo (int) PGCC_GG_HOLD_DAYS; ?> days. Held comments are under
        Comments &rarr; Pending, and Gravity Forms entries in its Spam folder.</p>
        <?php if ( 'released' === $flash ) : ?>
            <div class="notice notice-success"><p>Released and sent to your inbox.</p></div>
        <?php elseif ( 'release_failed' === $flash ) : ?>
            <div class="notice notice-error"><p>The email could not be sent. Check your site&rsquo;s email settings and try again.</p></div>
        <?php elseif ( 'deleted' === $flash ) : ?>
            <div class="notice notice-success"><p>Deleted.</p></div>
        <?php endif; ?>
        <?php if ( ! $rows ) : ?>
            <p><em>Nothing waiting for review.</em></p>
        <?php else : ?>
        <table class="widefat striped">
            <thead><tr><th>Received (UTC)</th><th>Form</th><th>Status</th><th>From</th><th>Message</th><th></th></tr></thead>
            <tbody>
            <?php
            foreach ( $rows as $r ) :
                $fields  = json_decode( (string) $r['payload'], true );
                $fields  = is_array( $fields ) ? $fields : array();
                $payload = pgcc_gg_payload( $fields );
                $form    = isset( $labels[ $r['form_plugin'] ] ) ? $labels[ $r['form_plugin'] ] : $r['form_plugin'];
                ?>
                <tr>
                    <td><?php echo esc_html( $r['created_at'] ); ?></td>
                    <td><?php echo esc_html( $form . ( '' !== $r['form_id'] ? ' #' . $r['form_id'] : '' ) ); ?></td>
                    <td><?php echo 'spam' === $r['status'] ? 'Marked spam' : 'Held for review'; ?>
                        <br><small><?php echo esc_html( str_replace( ',', ', ', (string) $r['reasons'] ) ); ?></small></td>
                    <td><?php echo esc_html( $r['sender_email'] ); ?></td>
                    <td style="max-width:420px"><?php echo esc_html( wp_trim_words( (string) $payload['message'], 40 ) ); ?></td>
                    <td style="white-space:nowrap">
                        <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" style="display:inline">
                            <?php wp_nonce_field( 'pgcc_gg_action' ); ?>
                            <input type="hidden" name="action" value="pgcc_gg_action">
                            <input type="hidden" name="id" value="<?php echo (int) $r['id']; ?>">
                            <button class="button button-primary" name="do" value="release">Not spam</button>
                            <button class="button" name="do" value="delete">Delete</button>
                        </form>
                    </td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
        <?php endif; ?>
    </div>
    <?php
}

/** One line for the main settings page's Spam protection row (already escaped). */
function pgcc_gg_settings_status_html() {
    if ( ! pgcc_gg_active() ) {
        return esc_html( 'GraceGuard (an AI Privacy Center add-on) adds content screening and a review queue. Turn it on for this site in your AI Privacy Center dashboard.' );
    }
    $held = count( pgcc_gg_list( 500 ) );
    return sprintf(
        '<strong>%s</strong> <a href="%s">%s</a>',
        esc_html( 'GraceGuard is active.' ),
        esc_url( admin_url( 'options-general.php?page=pgcc-held-messages' ) ),
        esc_html( sprintf(
            /* translators: %s: number of held messages */
            _n( '%s message waiting for review', '%s messages waiting for review', $held, 'puregrace-consent-connector' ),
            number_format_i18n( $held )
        ) )
    );
}
