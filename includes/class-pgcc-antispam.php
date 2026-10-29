<?php
/**
 * PureGrace Consent Connector — spam protection basics (1.11.0).
 *
 * Free for every site, and runs entirely inside WordPress: no visitor data is
 * sent anywhere, no cookie is set, and visitors never see a CAPTCHA.
 *
 * Four checks, applied to the form plugins wired up in
 * class-pgcc-antispam-adapters.php:
 *
 *   1. Honeypot   — a hidden field people never see or fill; bots do.
 *   2. Timing     — a signed token issued when the page loads. Submissions
 *                   faster than a person could type, older than the token's
 *                   lifetime, or with a forged/replayed token are spam.
 *   3. Proof of work — the browser quietly solves a small hashing puzzle tied
 *                   to the token (well under a second). Simple bots that never
 *                   run JavaScript can't produce it. Nothing is asked of the
 *                   visitor, so keyboard and screen-reader users are unaffected.
 *   4. Rate limit — repeated submissions from one address to one form.
 *
 * The token comes from a REST call made by the page's script, not from the
 * HTML, so page caching can't serve a stale token.
 *
 * Catches are handed back to each form plugin through its own spam mechanism
 * (spam folder, spam flag or validation error) — nothing is silently dropped.
 *
 * Signed-in users who can edit posts are never checked (site staff testing
 * their own forms).
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

define( 'PGCC_AS_MIN_SECONDS', 3 );
define( 'PGCC_AS_MAX_AGE', 6 * HOUR_IN_SECONDS );
define( 'PGCC_AS_DIFFICULTY', 14 );
define( 'PGCC_AS_RATE_LIMIT', 5 );
define( 'PGCC_AS_RATE_WINDOW', 10 * MINUTE_IN_SECONDS );
// A page token may be used a few times: a visitor who gets "please fill in
// your email" and submits again re-sends the same token. Beyond this it is a
// bot replaying one solved token.
define( 'PGCC_AS_TOKEN_USES', 5 );

/** Form integrations this release knows about: slug => label. */
function pgcc_antispam_integrations() {
    return array(
        'comments'     => 'WordPress comments',
        'registration' => 'WordPress and WooCommerce registration',
        'cf7'          => 'Contact Form 7',
        'wpforms'      => 'WPForms',
        'gravityforms' => 'Gravity Forms',
        'elementor'    => 'Elementor Pro forms',
        'fluentforms'  => 'Fluent Forms',
    );
}

// ---- Settings ----------------------------------------------------------------

function pgcc_antispam_enabled() {
    return '1' === (string) get_option( 'pgcc_antispam_enabled', '1' );
}

/** Whether this integration is ticked in settings (ignores the master switch). */
function pgcc_antispam_integration_selected( $slug ) {
    $on = get_option( 'pgcc_antispam_integrations', null );
    if ( ! is_array( $on ) ) {
        return true; // Never saved: everything on.
    }
    return in_array( $slug, $on, true );
}

function pgcc_antispam_integration_enabled( $slug ) {
    return pgcc_antispam_enabled() && pgcc_antispam_integration_selected( $slug );
}

/** Per-site HMAC secret, created on first use. Never leaves this site. */
function pgcc_antispam_secret() {
    $s = get_option( 'pgcc_antispam_secret', '' );
    if ( ! is_string( $s ) || strlen( $s ) < 32 ) {
        $s = function_exists( 'wp_generate_password' )
            ? wp_generate_password( 64, false, false )
            : bin2hex( random_bytes( 32 ) );
        update_option( 'pgcc_antispam_secret', $s, false );
    }
    return $s;
}

// ---- Token -------------------------------------------------------------------

/** Issue a token: timestamp, signature, puzzle challenge and difficulty. */
function pgcc_antispam_issue_token( $now = null ) {
    $t      = (int) ( null === $now ? time() : $now );
    $secret = pgcc_antispam_secret();
    return array(
        't' => $t,
        's' => hash_hmac( 'sha256', 't:' . $t, $secret ),
        'c' => substr( hash_hmac( 'sha256', 'c:' . $t, $secret ), 0, 32 ),
        'd' => (int) apply_filters( 'pgcc_antispam_difficulty', PGCC_AS_DIFFICULTY ),
    );
}

/** Number of leading zero bits in a binary string. */
function pgcc_antispam_leading_zero_bits( $bin ) {
    $bits = 0;
    $len  = strlen( $bin );
    for ( $i = 0; $i < $len; $i++ ) {
        $byte = ord( $bin[ $i ] );
        if ( 0 === $byte ) {
            $bits += 8;
            continue;
        }
        for ( $mask = 0x80; $mask > 0 && 0 === ( $byte & $mask ); $mask >>= 1 ) {
            $bits++;
        }
        break;
    }
    return $bits;
}

function pgcc_antispam_work_ok( $challenge, $nonce, $difficulty ) {
    if ( ! is_string( $nonce ) || ! preg_match( '/^\d{1,12}$/', $nonce ) ) {
        return false;
    }
    return pgcc_antispam_leading_zero_bits( hash( 'sha256', $challenge . ':' . $nonce, true ) ) >= $difficulty;
}

function pgcc_antispam_client_ip() {
    $ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
    // Behind a proxy/CDN the site owner can supply the real address.
    return (string) apply_filters( 'pgcc_antispam_client_ip', $ip );
}

// ---- The check ---------------------------------------------------------------

/**
 * Decide whether a submission is spam.
 *
 * @param array  $data     Submitted fields (usually $_POST).
 * @param string $form_key Identifies the form for rate limiting, e.g. "cf7:12".
 * @param int    $now      Override "now" (tests).
 * @return array { spam: bool, reason: string }
 */
function pgcc_antispam_check( $data, $form_key, $now = null ) {
    $now = (int) ( null === $now ? time() : $now );
    $get = function ( $k ) use ( $data ) {
        return ( is_array( $data ) && isset( $data[ $k ] ) && is_scalar( $data[ $k ] ) ) ? trim( (string) $data[ $k ] ) : '';
    };

    if ( function_exists( 'is_user_logged_in' ) && is_user_logged_in() && current_user_can( 'edit_posts' ) ) {
        return array( 'spam' => false, 'reason' => 'trusted_user' );
    }

    if ( '' !== $get( 'pgcc_hp_website' ) ) {
        return array( 'spam' => true, 'reason' => 'honeypot' );
    }

    $t = $get( 'pgcc_as_t' );
    $s = $get( 'pgcc_as_s' );
    $n = $get( 'pgcc_as_n' );
    if ( '' === $t || '' === $s ) {
        return array( 'spam' => true, 'reason' => 'no_token' );
    }
    if ( ! ctype_digit( $t ) ) {
        return array( 'spam' => true, 'reason' => 'bad_token' );
    }
    $secret = pgcc_antispam_secret();
    if ( ! hash_equals( hash_hmac( 'sha256', 't:' . $t, $secret ), $s ) ) {
        return array( 'spam' => true, 'reason' => 'bad_token' );
    }
    $age = $now - (int) $t;
    if ( $age < (int) apply_filters( 'pgcc_antispam_min_seconds', PGCC_AS_MIN_SECONDS ) ) {
        return array( 'spam' => true, 'reason' => 'too_fast' );
    }
    if ( $age > PGCC_AS_MAX_AGE ) {
        return array( 'spam' => true, 'reason' => 'expired' );
    }
    $challenge  = substr( hash_hmac( 'sha256', 'c:' . $t, $secret ), 0, 32 );
    $difficulty = (int) apply_filters( 'pgcc_antispam_difficulty', PGCC_AS_DIFFICULTY );
    if ( ! pgcc_antispam_work_ok( $challenge, $n, $difficulty ) ) {
        return array( 'spam' => true, 'reason' => 'no_work' );
    }

    // A token may be re-sent a few times (form validation errors); a bot
    // replaying one solved token many times is not.
    $used_key = 'pgcc_as_u_' . substr( hash( 'sha256', $s . '|' . $n ), 0, 32 );
    $uses     = (int) get_transient( $used_key );
    if ( $uses >= (int) apply_filters( 'pgcc_antispam_token_uses', PGCC_AS_TOKEN_USES ) ) {
        return array( 'spam' => true, 'reason' => 'replay' );
    }

    $ip       = pgcc_antispam_client_ip();
    $rate_key = 'pgcc_as_r_' . substr( hash( 'sha256', $ip . '|' . $form_key ), 0, 32 );
    $count    = (int) get_transient( $rate_key );
    $limit    = (int) apply_filters( 'pgcc_antispam_rate_limit', PGCC_AS_RATE_LIMIT, $form_key );
    if ( '' !== $ip && $count >= $limit ) {
        return array( 'spam' => true, 'reason' => 'rate_limit' );
    }

    // Optional Cloudflare Turnstile (owner's own keys), checked last so the free
    // checks reject obvious bots without a call to Cloudflare.
    if ( function_exists( 'pgcc_ts_active' ) && pgcc_ts_active() ) {
        $ts = pgcc_ts_verify( $data );
        if ( '' !== $ts ) {
            return array( 'spam' => true, 'reason' => $ts );
        }
    }

    set_transient( $used_key, $uses + 1, PGCC_AS_MAX_AGE );
    if ( '' !== $ip ) {
        set_transient( $rate_key, $count + 1, PGCC_AS_RATE_WINDOW );
    }
    return array( 'spam' => false, 'reason' => 'ok' );
}

/** Plain-English reason, shown in form plugins' spam logs. */
function pgcc_antispam_reason_text( $reason ) {
    $map = array(
        'honeypot'   => 'Filled in a hidden field people never see.',
        'no_token'   => 'Sent without the page token (the page script never ran).',
        'bad_token'  => 'Sent with a forged page token.',
        'too_fast'   => 'Sent faster than a person could fill in the form.',
        'expired'    => 'Sent with an expired page token.',
        'no_work'    => 'Missing the background check the page script performs.',
        'replay'     => 'Re-used one page token for many submissions.',
        'rate_limit' => 'Too many submissions from one address in a short time.',
        'gg_spam'    => 'GraceGuard: the content looks like spam.',
        'gg_hold'    => 'GraceGuard: held for review.',
        'turnstile_missing' => 'Sent without completing the Turnstile check.',
        'turnstile_failed'  => 'Failed the Turnstile check.',
    );
    return isset( $map[ $reason ] ) ? $map[ $reason ] : 'Flagged as spam.';
}

/** Count a catch (shown on the settings page). */
function pgcc_antispam_record( $slug, $reason ) {
    $stats = get_option( 'pgcc_antispam_stats', array() );
    if ( ! is_array( $stats ) ) {
        $stats = array();
    }
    $stats['total']           = ( isset( $stats['total'] ) ? (int) $stats['total'] : 0 ) + 1;
    $stats['by'][ $slug ]     = ( isset( $stats['by'][ $slug ] ) ? (int) $stats['by'][ $slug ] : 0 ) + 1;
    $stats['reason'][ $reason ] = ( isset( $stats['reason'][ $reason ] ) ? (int) $stats['reason'][ $reason ] : 0 ) + 1;
    $stats['last']            = gmdate( 'c' );
    update_option( 'pgcc_antispam_stats', $stats, false );
    do_action( 'pgcc_antispam_caught', $slug, $reason );
}

// ---- REST: token -------------------------------------------------------------

if ( function_exists( 'add_action' ) ) {
    add_action( 'rest_api_init', 'pgcc_antispam_register_rest' );
}

function pgcc_antispam_register_rest() {
    register_rest_route( 'pgcc/v1', '/as/token', array(
        'methods'             => 'GET',
        'callback'            => 'pgcc_antispam_rest_token',
        'permission_callback' => '__return_true', // Public by design: it hands out a puzzle, nothing else.
    ) );
}

// Fallback for sites where a security plugin switches off the public REST API:
// the same token from admin-ajax, which those plugins leave alone.
if ( function_exists( 'add_action' ) ) {
    add_action( 'wp_ajax_nopriv_pgcc_as_token', 'pgcc_antispam_ajax_token' );
    add_action( 'wp_ajax_pgcc_as_token', 'pgcc_antispam_ajax_token' );
}

function pgcc_antispam_ajax_token() {
    nocache_headers();
    wp_send_json( pgcc_antispam_issue_token() );
}

function pgcc_antispam_rest_token() {
    $res = rest_ensure_response( pgcc_antispam_issue_token() );
    if ( is_object( $res ) && method_exists( $res, 'header' ) ) {
        $res->header( 'Cache-Control', 'no-store, max-age=0' );
    }
    return $res;
}

// ---- Front-end script --------------------------------------------------------

if ( function_exists( 'add_action' ) ) {
    add_action( 'wp_enqueue_scripts', 'pgcc_antispam_enqueue' );
    add_action( 'login_enqueue_scripts', 'pgcc_antispam_enqueue' );
}

function pgcc_antispam_enqueue() {
    if ( ! pgcc_antispam_enabled() ) {
        return;
    }
    wp_enqueue_script(
        'pgcc-antispam',
        plugins_url( 'assets/js/pgcc-antispam.js', PGCC_PLUGIN_DIR . 'puregrace-consent-connector.php' ),
        array(),
        PGCC_VERSION,
        true
    );
    wp_localize_script( 'pgcc-antispam', 'pgccAntispam', array(
        'tokenUrl'     => esc_url_raw( rest_url( 'pgcc/v1/as/token' ) ),
        'tokenUrlAjax' => esc_url_raw( admin_url( 'admin-ajax.php?action=pgcc_as_token' ) ),
    ) );
}

// ---- Settings page rows ------------------------------------------------------

if ( function_exists( 'add_action' ) ) {
    add_action( 'admin_init', 'pgcc_antispam_register_settings' );
}

function pgcc_antispam_register_settings() {
    register_setting( 'pgcc_settings', 'pgcc_antispam_enabled', array(
        'type'              => 'string',
        'sanitize_callback' => 'pgcc_antispam_sanitize_enabled',
        'default'           => '1',
    ) );
    register_setting( 'pgcc_settings', 'pgcc_antispam_integrations', array(
        'type'              => 'array',
        'sanitize_callback' => 'pgcc_antispam_sanitize_integrations',
    ) );
}

function pgcc_antispam_sanitize_enabled( $v ) {
    return '1' === (string) $v ? '1' : '0';
}

function pgcc_antispam_sanitize_integrations( $v ) {
    $known = array_keys( pgcc_antispam_integrations() );
    $v     = is_array( $v ) ? array_map( 'sanitize_key', $v ) : array();
    return array_values( array_intersect( $known, $v ) );
}

/** Rendered inside the settings <table> by the main settings page. */
function pgcc_antispam_render_setting_rows() {
    $stats = get_option( 'pgcc_antispam_stats', array() );
    $total = is_array( $stats ) && isset( $stats['total'] ) ? (int) $stats['total'] : 0;
    ?>
    <tr>
        <th scope="row">Spam protection</th>
        <td>
            <input type="hidden" name="pgcc_antispam_enabled" value="0" />
            <label>
                <input type="checkbox" id="pgcc_antispam_enabled" name="pgcc_antispam_enabled" value="1"
                       <?php checked( pgcc_antispam_enabled() ); ?> />
                Block spam on this site&rsquo;s forms
            </label>
            <p class="description">Invisible checks that stop bots without a CAPTCHA. They run entirely on
            this site: no visitor data is sent anywhere and no cookie is set. Caught submissions go to each
            form plugin&rsquo;s own spam folder or are rejected with its normal error message.</p>
            <fieldset style="margin-top:8px">
                <legend class="screen-reader-text">Forms to protect</legend>
                <?php foreach ( pgcc_antispam_integrations() as $slug => $label ) : ?>
                    <label style="display:block;margin:2px 0">
                        <input type="checkbox" name="pgcc_antispam_integrations[]" value="<?php echo esc_attr( $slug ); ?>"
                               <?php checked( pgcc_antispam_integration_selected( $slug ) ); ?> />
                        <?php echo esc_html( $label ); ?>
                    </label>
                <?php endforeach; ?>
            </fieldset>
            <p class="description">
                <?php
                echo esc_html( sprintf(
                    /* translators: %s: number of blocked submissions */
                    _n( '%s spam submission blocked so far.', '%s spam submissions blocked so far.', $total, 'puregrace-consent-connector' ),
                    number_format_i18n( $total )
                ) );
                ?>
            </p>
            <?php if ( function_exists( 'pgcc_gg_settings_status_html' ) ) : ?>
                <p class="description"><?php echo pgcc_gg_settings_status_html(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped inside. ?></p>
            <?php endif; ?>
        </td>
    </tr>
    <?php
    if ( function_exists( 'pgcc_ts_render_setting_rows' ) ) {
        pgcc_ts_render_setting_rows();
    }
}

// ---- One-time notice after upgrading -----------------------------------------

if ( function_exists( 'add_action' ) ) {
    add_action( 'admin_notices', 'pgcc_antispam_upgrade_notice' );
}

function pgcc_antispam_upgrade_notice() {
    if ( ! current_user_can( 'manage_options' ) || get_option( 'pgcc_antispam_notice_shown' ) ) {
        return;
    }
    // Guideline 11: like the plugin's other notices, speak only on our own
    // screens (Plugins list and our settings page) — and only count it as
    // shown once it has actually been displayed there.
    if ( ! function_exists( 'pgcc_is_plugin_screen' ) || ! pgcc_is_plugin_screen() ) {
        return;
    }
    update_option( 'pgcc_antispam_notice_shown', '1', false );
    ?>
    <div class="notice notice-info is-dismissible">
        <p><strong>PureGrace Consent Connector:</strong> spam protection is now on for your comments,
        registration and contact forms. It works invisibly, without a CAPTCHA, and sends no visitor data
        anywhere. You can change it under
        <a href="<?php echo esc_url( admin_url( 'options-general.php?page=puregrace-consent-connector' ) ); ?>">Settings &rarr; AI Privacy Center</a>.</p>
    </div>
    <?php
}
