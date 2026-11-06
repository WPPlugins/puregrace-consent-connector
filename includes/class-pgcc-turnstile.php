<?php
/**
 * PureGrace Consent Connector — optional Cloudflare Turnstile (1.12.2).
 *
 * Off by default. For site owners who want a visible challenge on top of the
 * invisible checks, using THEIR OWN Turnstile keys (free from Cloudflare). When
 * on, a Turnstile widget is added to the same forms the spam basics protect,
 * and the answer is verified with Cloudflare when the form is submitted.
 *
 * Trade-off, stated in the settings: Turnstile loads from Cloudflare for every
 * visitor. Cloudflare says it does not use cookies for tracking, but it is
 * still a third party processing visitor data, so sites with EU/UK visitors
 * should name it in their privacy notice. Most sites don't need it: the
 * invisible checks and GraceGuard catch spam without any third party.
 *
 * Consent: AI Privacy Center's consent banner treats challenges.cloudflare.com
 * as "functional", so where consent is required the widget only loads after the
 * visitor accepts. A submission WITHOUT a Turnstile answer is therefore let
 * through by default (the invisible checks still ran); the owner can choose to
 * block it instead. A WRONG answer is always spam.
 *
 * Fail open: if Cloudflare can't be reached, the submission is not blocked
 * (the other checks still apply).
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

// Cloudflare Turnstile is an optional third-party service (off unless the site
// owner turns it on with their own keys), disclosed under External services.
define( 'PGCC_TS_VERIFY_URL', 'https://challenges.cloudflare.com/turnstile/v0/siteverify' ); // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- server-side verification API of an optional, disclosed service.
define( 'PGCC_TS_SCRIPT_URL', 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit' ); // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Cloudflare's Turnstile script cannot be self-hosted; optional and disclosed.

function pgcc_ts_active() {
    return pgcc_antispam_enabled()
        && '1' === (string) get_option( 'pgcc_ts_enabled', '0' )
        && '' !== (string) get_option( 'pgcc_ts_site_key', '' )
        && '' !== (string) get_option( 'pgcc_ts_secret', '' );
}

/**
 * Verify a Turnstile answer. Returns '' when OK (or when Cloudflare can't be
 * reached: fail open), otherwise a reason code for pgcc_antispam_check.
 * A token that already passed is accepted again for 5 minutes, so a form that
 * comes back with a validation error can be re-sent.
 */
function pgcc_ts_verify( $data ) {
    $token = ( is_array( $data ) && isset( $data['cf-turnstile-response'] ) && is_scalar( $data['cf-turnstile-response'] ) )
        ? trim( (string) $data['cf-turnstile-response'] ) : '';
    if ( '' === $token && isset( $_POST['cf-turnstile-response'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- public form; verified with Cloudflare below.
        $token = trim( sanitize_text_field( wp_unslash( $_POST['cf-turnstile-response'] ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
    }
    if ( '' === $token ) {
        return 'block' === (string) get_option( 'pgcc_ts_missing', 'allow' ) ? 'turnstile_missing' : '';
    }
    if ( strlen( $token ) > 2048 ) {
        return 'turnstile_failed';
    }
    $seen = 'pgcc_ts_ok_' . substr( hash( 'sha256', $token ), 0, 32 );
    if ( get_transient( $seen ) ) {
        return '';
    }
    $args = array(
        'secret'   => (string) get_option( 'pgcc_ts_secret', '' ),
        'response' => $token,
    );
    $ip = function_exists( 'pgcc_antispam_client_ip' ) ? pgcc_antispam_client_ip() : '';
    if ( '' !== $ip ) {
        $args['remoteip'] = $ip; // Sent to Cloudflare only, as Turnstile requires.
    }
    $resp = wp_remote_post( PGCC_TS_VERIFY_URL, array( 'timeout' => 5, 'body' => $args ) );
    if ( is_wp_error( $resp ) || (int) wp_remote_retrieve_response_code( $resp ) >= 500 ) {
        return ''; // fail open
    }
    $body = json_decode( (string) wp_remote_retrieve_body( $resp ), true );
    if ( is_array( $body ) && ! empty( $body['success'] ) ) {
        set_transient( $seen, 1, 5 * MINUTE_IN_SECONDS );
        return '';
    }
    $codes = is_array( $body ) && isset( $body['error-codes'] ) && is_array( $body['error-codes'] ) ? $body['error-codes'] : array();
    // Misconfigured keys are the owner's problem, not the visitor's: don't block.
    if ( array_intersect( $codes, array( 'missing-input-secret', 'invalid-input-secret' ) ) ) {
        update_option( 'pgcc_ts_key_error', gmdate( 'c' ), false );
        return '';
    }
    return 'turnstile_failed';
}

// ---- Front end -----------------------------------------------------------------

if ( function_exists( 'add_action' ) ) {
    add_action( 'wp_enqueue_scripts', 'pgcc_ts_enqueue', 20 );
    add_action( 'admin_init', 'pgcc_ts_register_settings' );
}

function pgcc_ts_enqueue() {
    if ( ! pgcc_ts_active() ) {
        return;
    }
    wp_enqueue_script( 'pgcc-turnstile-api', PGCC_TS_SCRIPT_URL, array(), null, true ); // phpcs:ignore WordPress.WP.EnqueuedResourceParameters.MissingVersion -- Cloudflare's own versioned URL.
    $site_key = (string) get_option( 'pgcc_ts_site_key', '' );
    $js       = '(function(){var k=' . wp_json_encode( $site_key ) . ';'
        . 'function add(f){if(f.__pgccTs||!f.__pgccAs||!window.turnstile)return;f.__pgccTs=true;'
        . 'var d=document.createElement("div");d.className="pgcc-turnstile";d.style.margin="8px 0";'
        . 'var b=f.querySelector("[type=submit],button:not([type=button])");'
        . 'if(b&&b.parentNode&&f.contains(b.parentNode))b.parentNode.insertBefore(d,b);else f.appendChild(d);'
        . 'window.turnstile.render(d,{sitekey:k,"response-field-name":"cf-turnstile-response"});}'
        . 'function all(){var fs=document.querySelectorAll("form");for(var i=0;i<fs.length;i++)add(fs[i]);}'
        . 'function go(){if(!window.turnstile){return setTimeout(go,200);}all();'
        . 'if(window.MutationObserver)new MutationObserver(function(){setTimeout(all,300);}).observe(document.body,{childList:true,subtree:true});}'
        . 'if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",go);else go();})();';
    wp_add_inline_script( 'pgcc-turnstile-api', $js, 'after' );
}

// ---- Settings ------------------------------------------------------------------

function pgcc_ts_register_settings() {
    register_setting( 'pgcc_settings', 'pgcc_ts_enabled', array(
        'type'              => 'string',
        'sanitize_callback' => function ( $v ) { return '1' === (string) $v ? '1' : '0'; },
        'default'           => '0',
    ) );
    register_setting( 'pgcc_settings', 'pgcc_ts_missing', array(
        'type'              => 'string',
        'sanitize_callback' => function ( $v ) { return 'block' === (string) $v ? 'block' : 'allow'; },
        'default'           => 'allow',
    ) );
    register_setting( 'pgcc_settings', 'pgcc_ts_site_key', array(
        'type'              => 'string',
        'sanitize_callback' => function ( $v ) { return preg_replace( '/[^A-Za-z0-9_\-]/', '', (string) $v ); },
    ) );
    register_setting( 'pgcc_settings', 'pgcc_ts_secret', array(
        'type'              => 'string',
        // Blank means "keep the saved secret" (it is never printed back into the page).
        'sanitize_callback' => function ( $v ) {
            $v = preg_replace( '/[^A-Za-z0-9_\-]/', '', (string) $v );
            if ( '' !== $v ) {
                delete_option( 'pgcc_ts_key_error' );
            }
            return '' === $v ? (string) get_option( 'pgcc_ts_secret', '' ) : $v;
        },
    ) );
}

/** Rendered by pgcc_antispam_render_setting_rows(). */
function pgcc_ts_render_setting_rows() {
    $has_secret = '' !== (string) get_option( 'pgcc_ts_secret', '' );
    ?>
    <tr>
        <th scope="row">Cloudflare Turnstile <span style="font-weight:normal">(optional)</span></th>
        <td>
            <input type="hidden" name="pgcc_ts_enabled" value="0" />
            <label>
                <input type="checkbox" name="pgcc_ts_enabled" value="1" <?php checked( '1', (string) get_option( 'pgcc_ts_enabled', '0' ) ); ?> />
                Add a Turnstile check to protected forms
            </label>
            <p class="description">Most sites don&rsquo;t need this: the invisible checks above (and GraceGuard) stop spam without any
            third party. Turnstile loads from Cloudflare for every visitor, so if you have visitors in the EU or UK, name Cloudflare
            in your privacy notice. Use your own free keys from the Cloudflare dashboard (Turnstile &rarr; Add site).</p>
            <p>
                <label>Site key<br />
                    <input type="text" class="regular-text code" name="pgcc_ts_site_key" autocomplete="off"
                           value="<?php echo esc_attr( (string) get_option( 'pgcc_ts_site_key', '' ) ); ?>" />
                </label>
            </p>
            <p>
                <label>Secret key<br />
                    <input type="password" class="regular-text code" name="pgcc_ts_secret" autocomplete="new-password" value=""
                           placeholder="<?php echo $has_secret ? esc_attr__( 'Saved — leave blank to keep it', 'puregrace-consent-connector' ) : ''; ?>" />
                </label>
            </p>
            <fieldset>
                <legend>When a visitor sends a form without completing Turnstile (for example, they haven&rsquo;t accepted cookies, so it never loaded):</legend>
                <label style="display:block"><input type="radio" name="pgcc_ts_missing" value="allow" <?php checked( 'block' !== get_option( 'pgcc_ts_missing', 'allow' ) ); ?> />
                    Let it through (recommended: the invisible checks still apply)</label>
                <label style="display:block"><input type="radio" name="pgcc_ts_missing" value="block" <?php checked( 'block', get_option( 'pgcc_ts_missing', 'allow' ) ); ?> />
                    Treat it as spam</label>
            </fieldset>
            <?php if ( get_option( 'pgcc_ts_key_error' ) ) : ?>
                <p class="description" style="color:#b32d2e">Cloudflare rejected the secret key, so Turnstile checks are being skipped. Paste the secret key again.</p>
            <?php endif; ?>
        </td>
    </tr>
    <?php
}
