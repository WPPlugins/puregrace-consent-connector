<?php
/**
 * Plugin Name: PureGrace Consent Connector for AI Privacy Center
 * Plugin URI: https://aiprivacycenter.com/wordpress-cookie-consent/
 * Description: Blocks hardcoded trackers server-side before the browser parses them, and connects your site to the AI Privacy Center consent platform (a service by Pure Grace AI, LLC).
 * Version: 1.14.6
 * Requires at least: 5.8
 * Requires PHP: 7.4
 * Author: Pure Grace AI, LLC
 * Author URI: https://puregraceai.com/
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: puregrace-consent-connector
 *
 * SCOPE:
 *   1. Settings — stores the site's widget key and platform endpoints. Policy
 *      pages themselves are written by the platform through WordPress core's
 *      REST API; see "NOTE ON POLICY DELIVERY" at the foot of this file.
 *   2. Widget snippet injection — enqueues the consent banner stub.
 *   3. Server-side output-buffer neutralization of hardcoded trackers (Track A
 *      prior-restraint) across four tag families: external <script src> tags,
 *      inline (no-src) <script> snippets, <img> tracking pixels, and <iframe>
 *      embeds. See class-pgcc-neutralizer.php for the transform and "CACHE
 *      INTERACTION" below for the cache caveat.
 *
 * CACHE INTERACTION (READ THIS):
 *   The rewrite runs in a PHP output buffer during page generation, so it always
 *   runs for an UNCACHED request and a full-page cache that captures our buffer
 *   stores the already-rewritten HTML. BUT a full-page cache drop-in
 *   (advanced-cache.php / WP_CACHE) can serve a cached page BEFORE plugins load —
 *   so a page cached while this feature was inactive (or by a cache whose buffer
 *   wrapped ours) can serve RAW tracker tags to anonymous visitors while a
 *   logged-in admin (who bypasses page cache) sees the rewrite working. That is a
 *   silent failure. Mitigations here: (a) best-effort purge of known caches when
 *   the widget key is saved, and (b) an admin notice when an incompatible cache
 *   plugin is detected, instructing the operator to purge and verify while
 *   logged OUT. We cannot guarantee ordering against an arbitrary cache drop-in.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

define( 'PGCC_VERSION', '1.14.6' );
define( 'PGCC_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );

// Production defaults. Centralized so the settings form, the wp_head injection,
// the self-host exemption list, and the unknown-host reporter can never drift
// apart. The API + widget bundles are served from the app host under
// /api/v1/widget/ (there is no api.* or cdn.* subdomain).
define( 'PGCC_DEFAULT_PLATFORM_URL', 'https://app.aiprivacycenter.com' );
define( 'PGCC_DEFAULT_STUB_URL', 'https://app.aiprivacycenter.com/api/v1/widget/apc-stub.min.js' );

require_once PGCC_PLUGIN_DIR . 'includes/class-pgcc-neutralizer.php';
require_once PGCC_PLUGIN_DIR . 'includes/class-pgcc-a11y-panel.php';
require_once PGCC_PLUGIN_DIR . 'includes/class-pgcc-scan-key.php';
require_once PGCC_PLUGIN_DIR . 'includes/class-pgcc-antispam.php';
require_once PGCC_PLUGIN_DIR . 'includes/class-pgcc-antispam-adapters.php';
require_once PGCC_PLUGIN_DIR . 'includes/class-pgcc-graceguard.php';
require_once PGCC_PLUGIN_DIR . 'includes/class-pgcc-turnstile.php';
require_once PGCC_PLUGIN_DIR . 'includes/class-pgcc-a11y-fixes.php';
require_once PGCC_PLUGIN_DIR . 'includes/class-pgcc-a11y-rules.php';
require_once PGCC_PLUGIN_DIR . 'includes/security-hardening.php';
register_deactivation_hook( __FILE__, 'pgcc_hardening_deactivate' );
register_deactivation_hook( __FILE__, 'pgcc_gg_deactivate' );

// ---------------------------------------------------------------------------
// Upgrade path from the pre-1.6.0 `apc_` option names
// ---------------------------------------------------------------------------

/**
 * In 1.6.0 the plugin was renamed and every declaration, option and action was
 * re-prefixed from `apc_` to `pgcc_`. Stored settings live in the options table
 * under the OLD names on any site that installed 1.5.x or earlier, so copy them
 * across once. The old rows are intentionally left in place: a downgrade then
 * still finds its settings, and nothing else reads them.
 */
add_action( 'plugins_loaded', 'pgcc_migrate_legacy_options' );
function pgcc_migrate_legacy_options() {
    if ( '1' === get_option( 'pgcc_options_migrated', '' ) ) {
        return;
    }

    $map = array(
        'apc_widget_key'    => 'pgcc_widget_key',
        'apc_platform_url'  => 'pgcc_platform_url',
        'apc_stub_url'      => 'pgcc_stub_url',
        'apc_gcm_enabled'   => 'pgcc_gcm_enabled',
        'apc_inject_banner' => 'pgcc_inject_banner',
    );

    foreach ( $map as $legacy => $current ) {
        $legacy_value = get_option( $legacy, null );
        if ( null === $legacy_value || false === $legacy_value ) {
            continue; // nothing stored under the old name
        }
        if ( null !== get_option( $current, null ) ) {
            continue; // never clobber a value already saved under the new name
        }
        update_option( $current, $legacy_value );
    }

    update_option( 'pgcc_options_migrated', '1' );
}

// ---------------------------------------------------------------------------
// Settings page
// ---------------------------------------------------------------------------

add_action( 'admin_menu', 'pgcc_add_settings_page' );
function pgcc_add_settings_page() {
    add_options_page(
        'PureGrace Consent Connector',      // browser title / page heading
        // Menu label carries the SERVICE name, not the plugin name: this is the
        // only place an operator goes looking, and they look for the product
        // they bought. The slug below is unchanged, so PGCC_SETTINGS_SCREEN and
        // every notice/asset gate that depends on it are unaffected.
        'AI Privacy Center',
        'manage_options',
        'puregrace-consent-connector',
        'pgcc_render_settings_page'
    );
}

/**
 * The screen id of this plugin's own settings page, as WordPress builds it for
 * a page added under Settings with add_options_page().
 */
const PGCC_SETTINGS_SCREEN = 'settings_page_puregrace-consent-connector';

/**
 * Whether the current admin screen is one where this plugin may speak: its own
 * settings page, or the Plugins list (where an operator is already looking at
 * plugin state). Everywhere else the plugin stays silent — see Guideline 11 on
 * not hijacking the dashboard.
 */
function pgcc_is_plugin_screen() {
    if ( ! function_exists( 'get_current_screen' ) ) {
        return false;
    }
    $screen = get_current_screen();
    if ( ! $screen ) {
        return false;
    }
    return PGCC_SETTINGS_SCREEN === $screen->id || 'plugins' === $screen->id;
}

/**
 * Static assets for the settings screen. Enqueued only on that screen, and only
 * ever as registered files — no markup is printed inline.
 */
add_action( 'admin_enqueue_scripts', 'pgcc_enqueue_admin_assets' );
function pgcc_enqueue_admin_assets( $hook_suffix ) {
    if ( PGCC_SETTINGS_SCREEN !== $hook_suffix ) {
        return;
    }

    wp_enqueue_script(
        'pgcc-admin-verify',
        plugins_url( 'assets/js/admin-verify.js', __FILE__ ),
        array(),
        PGCC_VERSION,
        true
    );

    wp_localize_script(
        'pgcc-admin-verify',
        'pgccVerify',
        array(
            'ajaxUrl'     => admin_url( 'admin-ajax.php' ),
            'nonce'       => wp_create_nonce( 'pgcc_verify_config' ),
            'checking'    => __( 'Checking…', 'puregrace-consent-connector' ),
            'done'        => __( 'Done.', 'puregrace-consent-connector' ),
            'unreachable' => __( 'Could not reach the server. Try again.', 'puregrace-consent-connector' ),
        )
    );
}

add_action( 'admin_init', 'pgcc_register_settings' );
function pgcc_register_settings() {
    register_setting( 'pgcc_settings', 'pgcc_widget_key', array(
        'type'              => 'string',
        'sanitize_callback' => 'pgcc_sanitize_widget_key',
    ) );
    register_setting( 'pgcc_settings', 'pgcc_platform_url', array(
        'type'              => 'string',
        'sanitize_callback' => 'esc_url_raw',
    ) );
    register_setting( 'pgcc_settings', 'pgcc_stub_url', array(
        'type'              => 'string',
        'sanitize_callback' => 'esc_url_raw',
    ) );
    register_setting( 'pgcc_settings', 'pgcc_gcm_enabled', array(
        'type'              => 'boolean',
        'sanitize_callback' => 'pgcc_sanitize_bool',
    ) );
    register_setting( 'pgcc_settings', 'pgcc_inject_banner', array(
        'type'              => 'boolean',
        'sanitize_callback' => 'pgcc_sanitize_bool',
    ) );
    register_setting( 'pgcc_settings', 'pgcc_show_credit', array(
        'type'              => 'boolean',
        'sanitize_callback' => 'pgcc_sanitize_bool',
    ) );
    register_setting( 'pgcc_settings', 'pgcc_hardening_mode', array(
        'type'              => 'string',
        'sanitize_callback' => 'pgcc_sanitize_hardening_mode',
        'default'           => 'remote',
    ) );
    register_setting( 'pgcc_settings', 'pgcc_hardening_hsts', array(
        'type'              => 'boolean',
        'sanitize_callback' => 'pgcc_sanitize_bool',
    ) );
}

/**
 * Whether to show the "Powered by AI Privacy Center" credit in the banner.
 *
 * DEFAULTS TO OFF, and must stay that way. Plugin directory guideline 10:
 * "All 'Powered By' or credit displays and links included in the plugin code
 * must be optional and default to *not* show on users' front-facing websites",
 * and "Users must opt-in to displaying any and all credits and links via
 * clearly stated and understandable choices". A plugin may also not "require
 * credit or links be displayed in order to function" -- so the banner works
 * identically either way.
 *
 * Note the asymmetry with pgcc_should_inject_banner(), which defaults ON:
 * that one is the plugin's function, this one is our advertising.
 */
function pgcc_should_show_credit() {
    return '1' === get_option( 'pgcc_show_credit', '' );
}

/**
 * Whether the plugin should inject the consent-banner stub into wp_head.
 * Defaults to ON. Turn OFF on a site that already loads the APC banner another
 * way (e.g. a theme snippet or a WPCode snippet) so the plugin runs ONLY the
 * server-side tracker neutralizer and does not load a second banner.
 * The option is only ever '' or '1'; a fresh install has no stored value, so we
 * treat "not set" as ON.
 */
function pgcc_should_inject_banner() {
    $val = get_option( 'pgcc_inject_banner', null );
    if ( null === $val || false === $val ) {
        return true; // default ON for fresh installs
    }
    return '1' === $val;
}

function pgcc_sanitize_bool( $value ) {
    return ( $value === '1' || $value === 1 || $value === true || $value === 'true' ) ? '1' : '';
}

function pgcc_sanitize_widget_key( $key ) {
    $key = sanitize_text_field( $key );
    if ( $key && ! preg_match( '/^wk_[a-f0-9]{32}$/', $key ) ) {
        add_settings_error( 'pgcc_widget_key', 'invalid', 'Widget key must match format: wk_ followed by 32 hex characters.' );
        return get_option( 'pgcc_widget_key', '' );
    }
    return $key;
}

/**
 * Links into the operator's AI Privacy Center account.
 *
 * The plugin is a connector: everything it is worth paying for -- scan findings,
 * privacy requests, generated documents, script classification -- lives in the
 * platform, and until now the settings screen was a dead end that never pointed
 * at any of it. Labels and paths below are copied from the dashboard's own
 * navigation (apps/dashboard/src/components/Layout.tsx) so a client reads the
 * same words in both places.
 *
 * Shown only once a Widget Key is saved; before that the getting-started panel
 * is the thing that should have their attention.
 */
function pgcc_dashboard_links() {
    return array(
        array( 'websites',        'Websites & scans',          'Scan results, cookies found, and the widget key for each site.' ),
        array( 'watch',           'Compliance Watch',          'What needs attention right now -- trackers firing before consent, score drops, new cookies.' ),
        array( 'privacy-requests','Privacy Requests',          'Incoming data subject requests, with the response deadline for each state.' ),
        array( 'documents',       'Documents',                 'Privacy notice, cookie notice and DPA -- generated, versioned and attorney-reviewed.' ),
        array( 'reconciliation',  'Blocked scripts & vendors', 'Scripts the scanner could not classify, waiting for a decision.' ),
    );
}

function pgcc_render_dashboard_panel() {
    if ( '' === get_option( 'pgcc_widget_key', '' ) ) {
        return;
    }
    ?>
    <hr style="margin:26px 0 18px;" />
    <h2>Your AI Privacy Center</h2>
    <p class="description" style="margin-bottom:10px;">
        This plugin handles the banner and the server-side blocking. Everything else happens in your
        account &mdash; these open in a new tab.
    </p>
    <ul style="margin:0 0 4px;">
        <?php foreach ( pgcc_dashboard_links() as $link ) : ?>
            <li style="margin-bottom:8px;">
                <a href="<?php echo esc_url( pgcc_dashboard_url( $link[0] ) ); ?>" target="_blank" rel="noopener"><strong><?php echo esc_html( $link[1] ); ?></strong></a>
                <span class="description">&mdash; <?php echo esc_html( $link[2] ); ?></span>
            </li>
        <?php endforeach; ?>
    </ul>
    <?php
}

/**
 * Short, numbered "what to do next" panel. Shown only while the plugin is
 * unconfigured: once a Widget Key is saved there is nothing left to instruct,
 * and a permanent banner on a working install is just noise.
 */
function pgcc_render_getting_started() {
    if ( '' !== get_option( 'pgcc_widget_key', '' ) ) {
        return;
    }
    ?>
    <div class="card" style="max-width:780px;padding:4px 20px 12px;">
        <h2 style="margin-top:14px;">Getting started</h2>
        <p>This plugin connects this site to your AI Privacy Center account. Four steps, once:</p>
        <ol style="margin-left:18px;">
            <li><strong>Copy your Widget Key.</strong>
                <a href="<?php echo esc_url( pgcc_dashboard_url( 'install' ) ); ?>" target="_blank" rel="noopener">Open your AI Privacy Center dashboard</a>
                and copy the key shown for this website. Each site has its own key.</li>
            <li><strong>Paste it below and save.</strong> Nothing is blocked and no banner is shown until a key is saved.</li>
            <li><strong>If this site already shows the consent banner another way</strong> &mdash; a theme option, or a
                snippet plugin such as WPCode &mdash; untick <em>Inject the consent banner</em> below, or visitors will see two.</li>
            <li><strong>Purge your page cache, then check.</strong> Use <em>Verify configuration</em> at the bottom of this
                page, then load your site in a private window &mdash; a page cached before the plugin was active can keep
                serving unblocked tracker tags to visitors even though it looks right to you.</li>
        </ol>
        <p class="description">No account yet? See
            <a href="https://aiprivacycenter.com/wordpress-cookie-consent/" target="_blank" rel="noopener">aiprivacycenter.com</a>.</p>
    </div>
    <?php
}

function pgcc_render_settings_page() {
    if ( ! current_user_can( 'manage_options' ) ) {
        return;
    }
    ?>
    <div class="wrap">
        <h1>PureGrace Consent Connector</h1>
        <?php pgcc_render_getting_started(); ?>
        <form method="post" action="options.php">
            <?php settings_fields( 'pgcc_settings' ); ?>
            <table class="form-table">
                <tr>
                    <th scope="row"><label for="pgcc_widget_key">Widget Key</label></th>
                    <td>
                        <input type="text" id="pgcc_widget_key" name="pgcc_widget_key"
                               value="<?php echo esc_attr( get_option( 'pgcc_widget_key', '' ) ); ?>"
                               class="regular-text" placeholder="wk_abc123..." />
                        <p class="description">Your AI Privacy Center widget key &mdash;
                            <a href="<?php echo esc_url( pgcc_dashboard_url( 'install' ) ); ?>" target="_blank" rel="noopener">find it in your dashboard</a>,
                            under Install (or Websites) for this site.</p>
                    </td>
                </tr>
                <?php pgcc_a11y_render_setting_row(); ?>
                <?php pgcc_antispam_render_setting_rows(); ?>
                <tr>
                    <th scope="row"><label for="pgcc_platform_url">Platform URL</label></th>
                    <td>
                        <input type="url" id="pgcc_platform_url" name="pgcc_platform_url"
                               value="<?php echo esc_attr( get_option( 'pgcc_platform_url', PGCC_DEFAULT_PLATFORM_URL ) ); ?>"
                               class="regular-text" />
                        <p class="description">The AI Privacy Center API base URL.</p>
                    </td>
                </tr>
                <tr>
                    <th scope="row"><label for="pgcc_stub_url">Widget Stub URL</label></th>
                    <td>
                        <input type="url" id="pgcc_stub_url" name="pgcc_stub_url"
                               value="<?php echo esc_attr( get_option( 'pgcc_stub_url', PGCC_DEFAULT_STUB_URL ) ); ?>"
                               class="regular-text" />
                        <p class="description">URL for the consent banner stub script.</p>
                    </td>
                </tr>
                <tr>
                    <th scope="row">Consent Banner</th>
                    <td>
                        <label>
                            <input type="checkbox" id="pgcc_inject_banner" name="pgcc_inject_banner" value="1"
                                   <?php checked( pgcc_should_inject_banner() ); ?> />
                            Inject the AI Privacy Center consent banner on this site
                        </label>
                        <p class="description">Leave this ON for a normal install. Turn it OFF only if this
                        site already loads the AI Privacy Center banner another way (a theme or WPCode
                        snippet) — then the plugin runs the server-side tracker blocker only, and won't load
                        a second banner.</p>
                    </td>
                </tr>
                <tr>
                    <th scope="row">Attribution</th>
                    <td>
                        <label>
                            <input type="checkbox" id="pgcc_show_credit" name="pgcc_show_credit" value="1"
                                   <?php checked( pgcc_should_show_credit() ); ?> />
                            Show &ldquo;Powered by AI Privacy Center&rdquo; in the banner
                        </label>
                        <p class="description"><strong>We&rsquo;d love your help!</strong> If AI Privacy Center has been
                        useful to you, checking this box is a simple way to help other site owners find us.</p>
                        <p class="description">Off by default. Ticking this adds a small credit line with a
                        link to aiprivacycenter.com at the bottom of the consent banner, visible to your
                        visitors. The banner works exactly the same either way &mdash; nothing is gated on
                        this.</p>
                    </td>
                </tr>
                <tr>
                    <th scope="row">Google Consent Mode</th>
                    <td>
                        <label>
                            <input type="checkbox" id="pgcc_gcm_enabled" name="pgcc_gcm_enabled" value="1"
                                   <?php checked( get_option( 'pgcc_gcm_enabled', '' ), '1' ); ?> />
                            This site runs Google Consent Mode
                        </label>
                        <p class="description">When enabled, Google tag scripts (Analytics, Tag Manager)
                        are left in place so Consent Mode governs them instead of being neutralized by
                        the server rewrite. Leave unchecked to hard-block Google tags like any other tracker.</p>
                    </td>
                </tr>
                <tr>
                    <th scope="row">Security hardening</th>
                    <td>
                        <?php $pgcc_mode = pgcc_hardening_mode(); $pgcc_eff = pgcc_hardening_effective(); ?>
                        <fieldset>
                            <label><input type="radio" name="pgcc_hardening_mode" value="remote" <?php checked( $pgcc_mode, 'remote' ); ?> />
                                Follow the &ldquo;Harden my site&rdquo; switch in my AI Privacy Center dashboard</label><br />
                            <label><input type="radio" name="pgcc_hardening_mode" value="on" <?php checked( $pgcc_mode, 'on' ); ?> />
                                Always on (set here)</label><br />
                            <label><input type="radio" name="pgcc_hardening_mode" value="off" <?php checked( $pgcc_mode, 'off' ); ?> />
                                Off</label>
                        </fieldset>
                        <p style="margin-top:8px;">
                            <label>
                                <input type="checkbox" name="pgcc_hardening_hsts" value="1" <?php checked( get_option( 'pgcc_hardening_hsts', '' ), '1' ); ?> />
                                Also send HSTS when &ldquo;Always on&rdquo; is selected
                            </label>
                        </p>
                        <p class="description">When on, the plugin redirects http:// visits to https:// and sends
                        X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy and a baseline
                        Content-Security-Policy that does not restrict scripts. It also hides the WordPress version.
                        HSTS makes browsers use HTTPS for a year; tick it only once HTTPS works on every page.
                        Some hosts set or remove these headers at their own server; your security scan shows what
                        actually reaches visitors.</p>
                        <p class="description"><strong>Right now:</strong>
                            <?php echo $pgcc_eff['enabled'] ? 'applied' . ( $pgcc_eff['hsts'] ? ', including HSTS' : ' (HSTS off)' ) : 'not applied'; ?>.</p>
                    </td>
                </tr>
            </table>
            <?php submit_button(); ?>
        </form>

        <hr />
        <h2>Verify configuration</h2>
        <p class="description">
            Confirms your Widget Key is recognized by AI Privacy Center and reports what this plugin is
            currently doing. Save your settings first, then verify.
        </p>
        <p>
            <button type="button" class="button" id="pgcc-verify-btn">Verify configuration</button>
            <span id="pgcc-verify-result" style="margin-left:8px;"></span>
        </p>
        <?php pgcc_render_dashboard_panel(); ?>
    </div>
    <?php
}

// ---------------------------------------------------------------------------
// "Verify configuration" — pulls from the platform to confirm the key is real
// and reports the plugin's current blocking state, so a non-expert gets an
// unambiguous "you're protected" / "here's what's wrong" instead of guessing.
// ---------------------------------------------------------------------------

add_action( 'wp_ajax_pgcc_verify_config', 'pgcc_ajax_verify_config' );
function pgcc_ajax_verify_config() {
    check_ajax_referer( 'pgcc_verify_config' );
    if ( ! current_user_can( 'manage_options' ) ) {
        wp_send_json_error( array( 'message' => 'Not allowed.' ), 403 );
    }

    $key = get_option( 'pgcc_widget_key', '' );
    if ( '' === $key ) {
        wp_send_json_error( array( 'lines' => array(
            '✗ No Widget Key is set — tracker blocking is OFF. Enter your key above and Save.',
        ) ) );
    }
    if ( ! preg_match( '/^wk_[a-f0-9]{32}$/', $key ) ) {
        wp_send_json_error( array( 'lines' => array(
            '✗ The Widget Key is not in the expected format (wk_ + 32 hex characters).',
        ) ) );
    }

    $platform  = rtrim( get_option( 'pgcc_platform_url', PGCC_DEFAULT_PLATFORM_URL ), '/' );
    $gcm_on    = ( '1' === get_option( 'pgcc_gcm_enabled', '' ) );
    $injecting = pgcc_should_inject_banner();

    // Ask the platform whether it recognizes this key. 200 = recognized.
    $resp = wp_remote_get(
        $platform . '/api/v1/widget/' . rawurlencode( $key ) . '/config',
        array( 'timeout' => 8, 'headers' => array( 'Accept' => 'application/json' ) )
    );

    $lines = array();
    if ( is_wp_error( $resp ) ) {
        wp_send_json_error( array( 'lines' => array(
            '✗ Could not reach AI Privacy Center at ' . $platform . ' (' . $resp->get_error_message() . ').',
            'Check the Platform URL above and that your server can make outbound requests.',
        ) ) );
    }

    $code = (int) wp_remote_retrieve_response_code( $resp );
    if ( 200 !== $code ) {
        wp_send_json_error( array( 'lines' => array(
            '✗ AI Privacy Center did not recognize this Widget Key (HTTP ' . $code . ').',
            'Copy the key again from your dashboard → Website Settings, Save, then re-verify.',
        ) ) );
    }

    // Key is valid + recognized. Report what the plugin is doing.
    $lines[] = '✓ Widget Key recognized by AI Privacy Center.';
    $lines[] = $gcm_on
        ? '⚠ Google Consent Mode is ON — Google tags are NOT hard-blocked. Uncheck it if a scan still flags Google.'
        : '✓ Server-side tracker blocking is active (Google tags are hard-blocked until consent).';
    $lines[] = $injecting
        ? '✓ The consent banner is being injected by this plugin.'
        : 'ℹ Banner injection is OFF (you load the banner elsewhere); the plugin is blocking trackers only.';

    $caches = pgcc_detect_cache_plugins();
    if ( ! empty( $caches ) ) {
        $lines[] = '⚠ A full-page cache is active (' . implode( ', ', $caches ) . '). Purge it, then re-check logged out.';
    }

    wp_send_json_success( array( 'lines' => $lines ) );
}

// ---------------------------------------------------------------------------
// Widget snippet injection into wp_head
// ---------------------------------------------------------------------------

// Registered/enqueued via the standard WordPress script API (wp.org Plugin
// Repo guidelines require this — a raw printf()'d <script> tag is flagged by
// Plugin Check as WordPress.WP.EnqueuedResources.NonEnqueuedScript). Hooked at
// priority 0 on wp_enqueue_scripts — the earliest normal front-end enqueue
// point, before themes/other plugins register their own scripts at the
// default priority 10 — so this still prints first among head scripts,
// preserving the "load synchronously before any other script" requirement.
add_action( 'wp_enqueue_scripts', 'pgcc_enqueue_widget_snippet', 0 );
function pgcc_enqueue_widget_snippet() {
    // The superseded "AI Privacy Center" plugin is still active and will enqueue
    // its own banner stub on this same request. Stand down rather than put a
    // second banner in front of the visitor; the admin notice says why, and the
    // server-side neutralizer below is deliberately NOT gated on this -- running
    // both is harmless (the rewrite is idempotent) and the newer one covers
    // inline scripts, pixels and iframes that 1.5.x did not.
    if ( pgcc_legacy_plugin_active() ) {
        return;
    }

    // Operator opted this site out of banner injection (banner loaded elsewhere).
    if ( ! pgcc_should_inject_banner() ) {
        return;
    }

    $widget_key = get_option( 'pgcc_widget_key', '' );
    $stub_url   = get_option( 'pgcc_stub_url', PGCC_DEFAULT_STUB_URL );

    if ( empty( $widget_key ) || empty( $stub_url ) ) {
        return;
    }

    // No version string on the platform-hosted stub (null = no ?ver=; false
    // would add WordPress's own version); print in <head> (false = not in footer).
    wp_register_script( 'pgcc-widget-stub', esc_url( $stub_url ), array(), null, false ); // phpcs:ignore WordPress.WP.EnqueuedResourceParameters.MissingVersion, WordPress.WP.EnqueuedResourceParameters.NoExplicitVersion -- the stub is served by the AI Privacy Center platform and versioned there.
    wp_enqueue_script( 'pgcc-widget-stub' );
}

// The enqueue API has no built-in way to add a custom attribute, so the
// data-apc-key attribute (which the stub script reads to identify this site)
// is attached here via the standard script_loader_tag filter.
add_filter( 'script_loader_tag', 'pgcc_add_widget_key_attribute', 10, 2 );
function pgcc_add_widget_key_attribute( $tag, $handle ) {
    if ( 'pgcc-widget-stub' !== $handle ) {
        return $tag;
    }
    $widget_key = get_option( 'pgcc_widget_key', '' );
    if ( empty( $widget_key ) ) {
        return $tag;
    }
    $attrs = ' data-apc-key="' . esc_attr( $widget_key ) . '"';

    // Suppress the "Powered by" credit unless the site owner opted in. The
    // widget core reads data-apc-credit="0" off any script tag and omits the
    // credit; absent the attribute it renders, which is what a hand-pasted
    // snippet install (not governed by the plugin directory) still does.
    if ( ! pgcc_should_show_credit() ) {
        $attrs .= ' data-apc-credit="0"';
    }

    return str_replace( ' src=', $attrs . ' src=', $tag );
}

// ---------------------------------------------------------------------------
// Output-buffer tracker neutralization (Track A prior-restraint)
//
// HOOK / TIMING: we open the buffer on `template_redirect` at priority 0. That
// fires AFTER WordPress has resolved the request to a front-end view but BEFORE
// the theme template renders any output, so a single ob_start() captures the
// ENTIRE document (doctype + <head> + <body>). The buffer is processed by
// pgcc_rewrite_buffer() when PHP flushes it at end of request. Passing the
// callback to ob_start() means it runs exactly once on flush.
//
// IDEMPOTENT: the transform itself is idempotent (already-neutralized tags carry
// data-apc-blocked-by and no longer expose a src=, so a second pass is a no-op),
// and we guard buffer registration with a static flag so we never stack two
// buffers in one request.
//
// See the CACHE INTERACTION note in the plugin header for the full-page-cache
// caveat and the mitigations (purge-on-save + admin notice).
// ---------------------------------------------------------------------------

add_action( 'template_redirect', 'pgcc_maybe_start_buffer', 0 );
function pgcc_maybe_start_buffer() {
    static $started = false;
    if ( $started ) {
        return; // never stack a second buffer in one request
    }

    // Only front-end HTML page views. Skip admin, AJAX, REST, cron, JSON, feeds,
    // sitemaps, robots, and trackbacks — none of those are consent-banner pages
    // and rewriting them risks corrupting non-HTML payloads.
    if ( is_admin() ) {
        return;
    }
    if ( defined( 'DOING_AJAX' ) && DOING_AJAX ) {
        return;
    }
    if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
        return;
    }
    if ( defined( 'DOING_CRON' ) && DOING_CRON ) {
        return;
    }
    if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
        return;
    }
    if ( function_exists( 'wp_is_json_request' ) && wp_is_json_request() ) {
        return;
    }
    if ( is_feed() || is_trackback() || is_robots() ) {
        return;
    }

    // Nothing configured → do not touch the site's output at all.
    if ( '' === get_option( 'pgcc_widget_key', '' ) ) {
        return;
    }

    $started = true;
    ob_start( 'pgcc_rewrite_buffer' );
}

/**
 * Output-buffer callback. Receives the full captured document, neutralizes known
 * external tracker <script src> tags, fires best-effort capture of unknown
 * external hosts, and returns the rewritten HTML. On any doubt it returns the
 * buffer UNCHANGED — it must never corrupt or drop the page.
 */
function pgcc_rewrite_buffer( $html ) {
    // Only process HTML responses. If another Content-Type was set (XML, JSON,
    // an image, a PDF stream), leave the buffer byte-for-byte untouched.
    if ( ! pgcc_response_is_html() ) {
        return $html;
    }
    if ( ! is_string( $html ) || '' === $html ) {
        return $html;
    }

    $cfg = array(
        'site_host'   => pgcc_site_host(),
        'self_hosts'  => pgcc_self_hosts(),
        'gcm_enabled' => ( '1' === get_option( 'pgcc_gcm_enabled', '' ) ),
    );

    $out = PGCC_Neutralizer::rewrite( $html, $cfg );

    if ( ! empty( $out['unknown'] ) ) {
        pgcc_report_unknown_hosts( $out['unknown'] );
    }

    // Accessibility Monitor server-side rules (class-pgcc-a11y-rules.php) run
    // here, after neutralization, on the same captured document. A rule that
    // throws is skipped by the applier; the filter never drops the page.
    return apply_filters( 'pgcc_rewritten_html', $out['html'] );
}

/**
 * True only when the current response is (or is defaulting to) text/html. We
 * inspect already-sent headers; if a non-HTML Content-Type was set we bail.
 */
function pgcc_response_is_html() {
    foreach ( headers_list() as $header ) {
        if ( stripos( $header, 'content-type:' ) === 0 ) {
            return stripos( $header, 'text/html' ) !== false;
        }
    }
    // No explicit Content-Type yet → WordPress front-end defaults to text/html.
    return true;
}

/** First-party host derived from the site's home URL. */
function pgcc_site_host() {
    $host = wp_parse_url( home_url(), PHP_URL_HOST );
    return is_string( $host ) ? strtolower( $host ) : '';
}

/**
 * Hosts that belong to APC itself (the stub + platform) and must never be
 * neutralized — otherwise the rewrite would neuter the very script that releases
 * blocked trackers on consent.
 */
function pgcc_self_hosts() {
    $hosts = array();
    foreach ( array(
        get_option( 'pgcc_stub_url', PGCC_DEFAULT_STUB_URL ),
        get_option( 'pgcc_platform_url', PGCC_DEFAULT_PLATFORM_URL ),
    ) as $url ) {
        if ( ! empty( $url ) ) {
            $h = wp_parse_url( $url, PHP_URL_HOST );
            if ( is_string( $h ) && $h !== '' ) {
                $hosts[] = strtolower( $h );
            }
        }
    }
    return $hosts;
}

/**
 * Best-effort, non-blocking report of unknown external script hosts to the APC
 * platform (POST /api/v1/widget/unknown-scripts). Deduplicated two ways: the
 * caller passes already-unique hosts, and a 12h transient suppresses hosts we
 * have already reported so cached-miss pageviews don't re-POST the same host.
 */
function pgcc_report_unknown_hosts( array $hosts ) {
    $hosts = array_values( array_unique( array_filter( array_map( 'strtolower', $hosts ) ) ) );
    if ( empty( $hosts ) ) {
        return;
    }

    $seen = get_transient( 'pgcc_reported_unknown_hosts' );
    if ( ! is_array( $seen ) ) {
        $seen = array();
    }
    $new = array_values( array_diff( $hosts, $seen ) );
    if ( empty( $new ) ) {
        return; // every host already reported recently
    }

    $platform = get_option( 'pgcc_platform_url', PGCC_DEFAULT_PLATFORM_URL );
    $key      = get_option( 'pgcc_widget_key', '' );
    if ( empty( $platform ) || empty( $key ) ) {
        return;
    }

    wp_remote_post(
        rtrim( $platform, '/' ) . '/api/v1/widget/unknown-scripts',
        array(
            'timeout'  => 0.01,   // fire-and-forget
            'blocking' => false,  // never delay the page render
            'headers'  => array( 'Content-Type' => 'application/json' ),
            'body'     => wp_json_encode(
                array(
                    'widgetKey' => $key,
                    'hosts'     => array_slice( $new, 0, 50 ),
                )
            ),
        )
    );

    // Remember what we reported (cap the list so the transient can't grow
    // unbounded on a site with many distinct third-party hosts).
    $merged = array_slice( array_merge( $seen, $new ), -500 );
    set_transient( 'pgcc_reported_unknown_hosts', $merged, 12 * HOUR_IN_SECONDS );
}

// ---------------------------------------------------------------------------
// Full-page-cache compatibility — detect, warn, and purge-on-save
// ---------------------------------------------------------------------------

/**
 * Names of detected full-page cache plugins that can serve pre-rewrite HTML.
 *
 * Detection is belt-and-suspenders: constant/function probes AND an
 * is_plugin_active() check on the known plugin file path. The constant probes
 * alone MISSED an active W3 Total Cache on a live site (its constants/functions
 * were not defined at admin_notices time), which let stale pre-rewrite HTML
 * keep serving without any warning — so the active-plugin path is the reliable
 * backstop.
 */
function pgcc_detect_cache_plugins() {
    $found = array();

    if ( defined( 'WP_ROCKET_VERSION' ) || function_exists( 'rocket_clean_domain' )
        || pgcc_is_plugin_active( 'wp-rocket/wp-rocket.php' ) ) {
        $found[] = 'WP Rocket';
    }
    if ( defined( 'W3TC' ) || defined( 'W3TC_VERSION' ) || function_exists( 'w3tc_flush_all' )
        || pgcc_is_plugin_active( 'w3-total-cache/w3-total-cache.php' ) ) {
        $found[] = 'W3 Total Cache';
    }
    if ( defined( 'LSCWP_V' ) || defined( 'LSCWP_VERSION' )
        || pgcc_is_plugin_active( 'litespeed-cache/litespeed-cache.php' ) ) {
        $found[] = 'LiteSpeed Cache';
    }
    if ( defined( 'WPCACHEHOME' ) || function_exists( 'wp_cache_clear_cache' )
        || pgcc_is_plugin_active( 'wp-super-cache/wp-cache.php' ) ) {
        $found[] = 'WP Super Cache';
    }
    if ( defined( 'WPFC_MAIN_PATH' ) || function_exists( 'wpfc_clear_all_cache' )
        || pgcc_is_plugin_active( 'wp-fastest-cache/wpFastestCache.php' ) ) {
        $found[] = 'WP Fastest Cache';
    }
    return array_values( array_unique( $found ) );
}

/**
 * URL of a page in the operator's AI Privacy Center account. Built from the
 * stored Platform URL rather than the constant so a site pointed at a different
 * host still links to the right place.
 */
function pgcc_dashboard_url( $path = '' ) {
    $base = rtrim( get_option( 'pgcc_platform_url', PGCC_DEFAULT_PLATFORM_URL ), '/' );
    return $base . '/' . ltrim( $path, '/' );
}

/** Settings link on the plugin's own row of the Plugins screen. */
add_filter( 'plugin_action_links_' . plugin_basename( __FILE__ ), 'pgcc_plugin_action_links' );
function pgcc_plugin_action_links( $links ) {
    $settings = '<a href="' . esc_url( admin_url( 'options-general.php?page=puregrace-consent-connector' ) ) . '">Settings</a>';
    array_unshift( $links, $settings );
    return $links;
}

/**
 * Whether the superseded "AI Privacy Center" plugin (1.5.x and earlier) is
 * still active on this site.
 *
 * WordPress cannot treat this plugin as an upgrade of that one, because the
 * folder slug changed at 1.6.0. Both therefore stay installed, both stay
 * active, and both enqueue a consent-banner stub -- so the visitor sees two
 * banners. pgcc_enqueue_widget_snippet() stands this plugin's banner down
 * while that is true, and pgcc_legacy_plugin_notice() tells the operator why.
 *
 * The old plugin's code is loaded in the same request when it is active, so its
 * own constant and class are the authoritative signal and cost nothing to read.
 * The is_plugin_active() path is a belt-and-braces fallback for a renamed or
 * half-loaded copy, and is admin-only on purpose: it pulls in
 * wp-admin/includes/plugin.php, which has no business on a front-end request.
 */
function pgcc_legacy_plugin_active() {
    if ( defined( 'APC_VERSION' ) || class_exists( 'APC_Neutralizer' ) ) {
        return true;
    }
    if ( is_admin() ) {
        return pgcc_is_plugin_active( 'apc-privacy-center/apc-privacy-center.php' );
    }
    return false;
}

/** is_plugin_active() wrapper that loads the admin plugin API if needed. */
function pgcc_is_plugin_active( $plugin_file ) {
    if ( ! function_exists( 'is_plugin_active' ) ) {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
    }
    return is_plugin_active( $plugin_file );
}

/** Best-effort purge of every known cache we can reach. */
function pgcc_purge_known_caches() {
    if ( function_exists( 'rocket_clean_domain' ) ) {
        rocket_clean_domain();
    }
    if ( function_exists( 'w3tc_flush_all' ) ) {
        w3tc_flush_all();
    }
    if ( function_exists( 'wp_cache_clear_cache' ) ) {
        wp_cache_clear_cache();
    }
    if ( function_exists( 'wpfc_clear_all_cache' ) ) {
        wpfc_clear_all_cache();
    }
    // LiteSpeed listens on this action.
    do_action( 'litespeed_purge_all' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- LiteSpeed Cache's own purge action, fired on purpose.
}

// Purge known caches whenever the operator (re)configures the plugin so a stale,
// pre-rewrite cached copy cannot keep serving raw tracker tags.
add_action( 'update_option_pgcc_widget_key', 'pgcc_purge_known_caches', 10, 0 );
add_action( 'add_option_pgcc_widget_key', 'pgcc_purge_known_caches', 10, 0 );
add_action( 'update_option_pgcc_gcm_enabled', 'pgcc_purge_known_caches', 10, 0 );

// LOUD guardrail: the neutralizer buffer and the banner injection BOTH bail when
// the widget key is empty (see pgcc_maybe_start_buffer / pgcc_inject_widget_snippet),
// so an installed-but-unconfigured plugin silently protects nothing. Make that
// impossible to miss with a persistent error notice until a key is entered.
add_action( 'admin_notices', 'pgcc_missing_key_notice' );
function pgcc_missing_key_notice() {
    if ( ! current_user_can( 'manage_options' ) ) {
        return;
    }
    if ( ! pgcc_is_plugin_screen() ) {
        return; // Guideline 11 — only speak on our own screens
    }
    if ( '' !== get_option( 'pgcc_widget_key', '' ) ) {
        return; // key set — nothing to warn about
    }
    $settings_url = admin_url( 'options-general.php?page=puregrace-consent-connector' );
    echo '<div class="notice notice-error"><p><strong>PureGrace Consent Connector: tracker blocking is OFF.</strong> '
        . 'This plugin is active but has no Widget Key, so it is not blocking any trackers or showing the '
        . 'consent banner yet. <a href="' . esc_url( $settings_url ) . '">Enter your Widget Key</a> '
        . 'to turn protection on &mdash; you can '
        . '<a href="' . esc_url( pgcc_dashboard_url( 'install' ) ) . '" target="_blank" rel="noopener">copy it from your AI Privacy Center dashboard</a>.</p></div>';
}

// LOUD guardrail: the old plugin under its previous name is still active, so
// this plugin has stood its banner down to avoid showing the visitor two. That
// is invisible from the front end (the site looks fine -- the OLD banner is the
// one rendering), so say it plainly on our own screens until it is resolved.
add_action( 'admin_notices', 'pgcc_legacy_plugin_notice' );
function pgcc_legacy_plugin_notice() {
    if ( ! current_user_can( 'manage_options' ) ) {
        return;
    }
    if ( ! pgcc_is_plugin_screen() ) {
        return; // Guideline 11 -- only speak on our own screens
    }
    if ( ! pgcc_legacy_plugin_active() ) {
        return;
    }
    echo '<div class="notice notice-error"><p><strong>PureGrace Consent Connector: the older "AI Privacy Center" plugin is still active.</strong> '
        . 'This plugin replaces it under a new name, so WordPress keeps both installed rather than upgrading one to the other. '
        . 'To stop visitors seeing two consent banners, this plugin is not loading its banner until the old one is gone. '
        . 'Deactivate and delete <em>AI Privacy Center</em> on the '
        . '<a href="' . esc_url( admin_url( 'plugins.php' ) ) . '">Plugins screen</a>. '
        . 'Your Widget Key and settings have already been copied across, and server-side tracker blocking is running either way.</p></div>';
}

// Guardrail: Google Consent Mode EXEMPTS Google tags from server-side blocking.
// That is the correct choice only for operators who deliberately run Consent Mode
// Advanced; for everyone else it silently lets GA/Ads tags through and is the most
// common reason a compliance scan still flags Google after installing the plugin.
// Warn whenever the box is checked so the trade-off is a conscious choice.
add_action( 'admin_notices', 'pgcc_gcm_exemption_notice' );
function pgcc_gcm_exemption_notice() {
    if ( ! current_user_can( 'manage_options' ) ) {
        return;
    }
    if ( ! pgcc_is_plugin_screen() ) {
        return; // Guideline 11 — only speak on our own screens
    }
    if ( '' === get_option( 'pgcc_widget_key', '' ) ) {
        return; // the missing-key notice already covers this case
    }
    if ( '1' !== get_option( 'pgcc_gcm_enabled', '' ) ) {
        return; // box unchecked — Google tags ARE being blocked; nothing to warn
    }
    $settings_url = admin_url( 'options-general.php?page=puregrace-consent-connector' );
    echo '<div class="notice notice-warning is-dismissible"><p><strong>PureGrace Consent Connector:</strong> "Google Consent Mode" is '
        . 'turned ON, so Google Analytics / Ads / Tag Manager tags are <strong>left in place</strong> (Consent '
        . 'Mode governs them) and are NOT hard-blocked by this plugin. If your compliance scan still flags '
        . 'Google tags firing before consent, <a href="' . esc_url( $settings_url ) . '">uncheck "Google '
        . 'Consent Mode"</a> so they are blocked like any other tracker.</p></div>';
}

// Admin notice when an incompatible full-page cache is active.
add_action( 'admin_notices', 'pgcc_cache_compat_notice' );
function pgcc_cache_compat_notice() {
    if ( ! current_user_can( 'manage_options' ) ) {
        return;
    }
    if ( ! pgcc_is_plugin_screen() ) {
        return; // Guideline 11 — only speak on our own screens
    }
    if ( '' === get_option( 'pgcc_widget_key', '' ) ) {
        return;
    }
    $caches = pgcc_detect_cache_plugins();
    if ( empty( $caches ) ) {
        return;
    }
    echo '<div class="notice notice-warning is-dismissible"><p><strong>PureGrace Consent Connector:</strong> A full-page cache plugin ('
        . esc_html( implode( ', ', $caches ) )
        . ') is active. Server-side tracker neutralization runs while the page is generated, so you must '
        . '<strong>purge your full-page cache now</strong> and then verify in a logged-out / private window '
        . 'that hardcoded tracker scripts are neutralized. A page cached before this plugin was active can '
        . 'otherwise keep serving raw tracker tags to visitors even though it looks correct to you as an admin.</p></div>';
}

// ---------------------------------------------------------------------------
// NOTE ON POLICY DELIVERY
// ---------------------------------------------------------------------------
//
// Versions up to 1.5.2 registered a custom REST route (apc/v1/push-policy) that
// created and published pages from a posted payload. It was superseded by the
// platform writing policy pages through WordPress core's own REST API
// (/wp-json/wp/v2/pages) with an Application Password, which applies core's
// per-post capability checks instead of a plugin-level one. The custom route was
// therefore dead code guarding a page-publishing surface with a single broad
// capability check, and it was removed in 1.6.0. Do not reintroduce it: use core
// endpoints so capability and object-level checks stay in core's hands.
