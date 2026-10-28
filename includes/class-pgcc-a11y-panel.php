<?php
/**
 * PureGrace Consent Connector — Accessibility Monitor in-editor panel.
 *
 * Shows, on the post/page edit screen, the accessibility issues the platform's
 * most recent scan found on THIS page that the author can fix in the editor
 * (the "content" bucket: alt text, link text, heading order, lang, author-chosen
 * contrast). Theme/plugin and manual-review items are counted and linked to the
 * dashboard, not listed — they are not fixable here.
 *
 * Data: GET {platform}/api/v1/a11y/for-page?url=… with the site's Scan Key
 * (X-Scan-Key). Cached in a transient for 24 hours per page (spec §5.8); the
 * panel degrades to "last scanned on …" / "not connected" when the platform is
 * unreachable. Nothing is injected into the public site by this file.
 *
 * Requires the Scan Key (sk_…) from the dashboard (Websites → Scan key); the
 * Widget Key is public and is NOT used for this read.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

define( 'PGCC_A11Y_CACHE_TTL', DAY_IN_SECONDS );

// ---- Setting: Scan Key ------------------------------------------------------

add_action( 'admin_init', 'pgcc_a11y_register_setting' );
function pgcc_a11y_register_setting() {
    register_setting( 'pgcc_settings', 'pgcc_scan_key', array(
        'type'              => 'string',
        'sanitize_callback' => 'pgcc_a11y_sanitize_scan_key',
    ) );
}

function pgcc_a11y_sanitize_scan_key( $key ) {
    $key = sanitize_text_field( $key );
    if ( $key && ! preg_match( '/^sk_[a-f0-9]{32}$/', $key ) ) {
        add_settings_error( 'pgcc_scan_key', 'invalid', 'Scan key must match format: sk_ followed by 32 hex characters.' );
        return get_option( 'pgcc_scan_key', '' );
    }
    // A change made here is the owner's own. (The platform's REST install
    // overwrites this with 'platform' right after saving.)
    if ( $key !== get_option( 'pgcc_scan_key', '' ) ) {
        update_option( 'pgcc_scan_key_source', 'manual' );
    }
    return $key;
}

/** Rendered inside the settings <table> by the main settings page. */
function pgcc_a11y_render_setting_row() {
    ?>
    <tr>
        <th scope="row"><label for="pgcc_scan_key">Scan Key (Accessibility Monitor)</label></th>
        <td>
            <input type="text" id="pgcc_scan_key" name="pgcc_scan_key"
                   value="<?php echo esc_attr( get_option( 'pgcc_scan_key', '' ) ); ?>"
                   class="regular-text" placeholder="sk_abc123..." autocomplete="off" />
            <?php if ( 'platform' === get_option( 'pgcc_scan_key_source', '' ) && '' !== get_option( 'pgcc_scan_key', '' ) ) : ?>
            <p class="description"><strong>Set automatically by AI Privacy Center.</strong>
            Nothing to do here — your dashboard installs and replaces this key over your WordPress connection.</p>
            <?php else : ?>
            <p class="description">Lets the editor show the accessibility issues found on each page.
            When your site is connected in the AI Privacy Center dashboard (Install &amp; Platform Secret Keys → Keys &amp; Connections)
            with an Administrator account, this is filled in for you. Otherwise copy it from that page.
            Unlike the Widget Key, keep this one private.</p>
            <?php endif; ?>
        </td>
    </tr>
    <?php
}

// ---- Meta box (classic + block editor sidebar) ------------------------------

add_action( 'add_meta_boxes', 'pgcc_a11y_add_meta_box' );
function pgcc_a11y_add_meta_box() {
    if ( '' === get_option( 'pgcc_scan_key', '' ) ) {
        return;
    }
    $types = get_post_types( array( 'public' => true ), 'names' );
    foreach ( $types as $type ) {
        if ( 'attachment' === $type ) {
            continue;
        }
        add_meta_box(
            'pgcc-a11y-panel',
            'Accessibility issues on this page',
            'pgcc_a11y_render_meta_box',
            $type,
            'side',
            'default'
        );
    }
}

function pgcc_a11y_render_meta_box( $post ) {
    if ( ! current_user_can( 'edit_post', $post->ID ) ) {
        return;
    }
    $url = get_permalink( $post );
    if ( ! $url || 'publish' !== $post->post_status ) {
        echo '<p class="description">This panel fills in once the page is published and has been scanned.</p>';
        return;
    }
    $nonce = wp_create_nonce( 'pgcc_a11y_panel' );
    ?>
    <div id="pgcc-a11y-root" data-post="<?php echo (int) $post->ID; ?>" data-nonce="<?php echo esc_attr( $nonce ); ?>">
        <p class="description">Loading the most recent scan…</p>
    </div>
    <style>
        #pgcc-a11y-root .pgcc-a11y-issue { border-top: 1px solid #e5e7eb; padding: 6px 0; }
        #pgcc-a11y-root .pgcc-a11y-impact { display:inline-block; font-size:10px; font-weight:600; text-transform:uppercase; padding:1px 5px; border-radius:3px; margin-right:4px; background:#f3f4f6; color:#374151; }
        #pgcc-a11y-root .pgcc-a11y-impact.critical { background:#fee2e2; color:#991b1b; }
        #pgcc-a11y-root .pgcc-a11y-impact.serious { background:#ffedd5; color:#9a3412; }
        #pgcc-a11y-root .pgcc-a11y-impact.moderate { background:#fef3c7; color:#92400e; }
        #pgcc-a11y-root code { display:block; font-size:10px; color:#6b7280; white-space:pre-wrap; word-break:break-all; margin-top:2px; }
        #pgcc-a11y-root .pgcc-a11y-foot { font-size:10px; color:#6b7280; margin-top:8px; }
    </style>
    <script>
    (function(){
        var root = document.getElementById('pgcc-a11y-root');
        if (!root) return;
        var esc = function(s){ return String(s == null ? '' : s).replace(/[&<>"]/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]; }); };
        var body = new URLSearchParams({ action: 'pgcc_a11y_for_page', post: root.getAttribute('data-post'), _ajax_nonce: root.getAttribute('data-nonce') });
        fetch(ajaxurl, { method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/x-www-form-urlencoded'}, body: body.toString() })
        .then(function(r){ return r.json(); })
        .then(function(res){
            if (!res || !res.success) { root.innerHTML = '<p class="description">' + esc(res && res.data ? res.data : 'Could not reach AI Privacy Center.') + '</p>'; return; }
            var d = res.data, html = '';
            if (!d.scannedAt) { root.innerHTML = '<p class="description">This site has not been scanned yet. Run a scan from your AI Privacy Center dashboard.</p>'; return; }
            var when = new Date(d.scannedAt).toLocaleDateString();
            if (!d.issues.length) {
                html += '<p>Nothing you need to fix in the editor on this page as of ' + esc(when) + '.</p>';
            } else {
                html += '<p><strong>' + d.issues.length + '</strong> thing' + (d.issues.length === 1 ? '' : 's') + ' you can fix in this editor (scan of ' + esc(when) + '):</p>';
                d.issues.forEach(function(i){
                    html += '<div class="pgcc-a11y-issue"><span class="pgcc-a11y-impact ' + esc(i.impact) + '">' + esc(i.impact) + '</span>' + esc(i.help) +
                        (i.criterion ? ' <span style="color:#6b7280">· WCAG ' + esc(i.criterion) + '</span>' : '') +
                        (i.nodeCount > 1 ? ' <span style="color:#6b7280">· ' + i.nodeCount + ' elements</span>' : '') +
                        '<code>' + esc(i.html) + '</code>' +
                        '<a href="' + esc(i.helpUrl) + '" target="_blank" rel="noreferrer" style="font-size:11px">How to fix</a></div>';
                });
            }
            var other = (d.otherCounts.themePlugin || 0) + (d.otherCounts.manual || 0);
            if (other) html += '<p class="pgcc-a11y-foot">' + other + ' more issue' + (other === 1 ? '' : 's') + ' on this page belong to your theme/plugins or need a human review — see the dashboard.</p>';
            html += '<p class="pgcc-a11y-foot">' + esc(d.disclaimer || '') + (d.cached ? ' Cached; refreshes daily.' : '') + '</p>';
            root.innerHTML = html;
        })
        .catch(function(){ root.innerHTML = '<p class="description">Could not reach AI Privacy Center right now.</p>'; });
    })();
    </script>
    <?php
}

// ---- AJAX: fetch (cached) issues for this post's URL -------------------------

add_action( 'wp_ajax_pgcc_a11y_for_page', 'pgcc_a11y_ajax_for_page' );
function pgcc_a11y_ajax_for_page() {
    check_ajax_referer( 'pgcc_a11y_panel' );
    $post_id = isset( $_POST['post'] ) ? (int) $_POST['post'] : 0;
    if ( ! $post_id || ! current_user_can( 'edit_post', $post_id ) ) {
        wp_send_json_error( 'Not allowed.', 403 );
    }
    $key = get_option( 'pgcc_scan_key', '' );
    if ( '' === $key ) {
        wp_send_json_error( 'Add your Scan Key under Settings → PureGrace Consent Connector to see accessibility issues here.' );
    }
    $url = get_permalink( $post_id );
    if ( ! $url ) {
        wp_send_json_error( 'This page has no public URL yet.' );
    }

    $cache_key = 'pgcc_a11y_' . md5( $url );
    $cached    = get_transient( $cache_key );
    if ( is_array( $cached ) ) {
        $cached['cached'] = true;
        wp_send_json_success( $cached );
    }

    $platform = rtrim( get_option( 'pgcc_platform_url', PGCC_DEFAULT_PLATFORM_URL ), '/' );
    $resp     = wp_remote_get(
        $platform . '/api/v1/a11y/for-page?url=' . rawurlencode( $url ),
        array(
            'timeout' => 10,
            'headers' => array( 'X-Scan-Key' => $key, 'Accept' => 'application/json' ),
        )
    );
    if ( is_wp_error( $resp ) ) {
        wp_send_json_error( 'Could not reach AI Privacy Center: ' . $resp->get_error_message() );
    }
    $code = wp_remote_retrieve_response_code( $resp );
    $data = json_decode( wp_remote_retrieve_body( $resp ), true );
    if ( 401 === $code ) {
        wp_send_json_error( 'The Scan Key was not accepted. Check it under Settings → PureGrace Consent Connector.' );
    }
    if ( 200 !== $code || ! is_array( $data ) ) {
        wp_send_json_error( 'AI Privacy Center returned an unexpected response (HTTP ' . (int) $code . ').' );
    }
    // Bound what we store: 50 issues max, strings trimmed server-side already.
    $data['cached'] = false;
    set_transient( $cache_key, $data, PGCC_A11Y_CACHE_TTL );
    wp_send_json_success( $data );
}

// Invalidate the page's cache when it is updated, so a fix shows as pending re-scan
// rather than a stale list for 24h.
add_action( 'save_post', 'pgcc_a11y_flush_page_cache' );
function pgcc_a11y_flush_page_cache( $post_id ) {
    $url = get_permalink( $post_id );
    if ( $url ) {
        delete_transient( 'pgcc_a11y_' . md5( $url ) );
    }
}
