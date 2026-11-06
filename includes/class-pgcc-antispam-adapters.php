<?php
/**
 * PureGrace Consent Connector — spam protection: form plugin adapters (1.11.0).
 *
 * Each adapter hands a catch back through the form plugin's OWN spam
 * mechanism, so the site owner finds it where they already look and nothing
 * is silently dropped:
 *
 *   comments      → comment saved with status "spam" (Comments → Spam)
 *   registration  → registration refused with an error (WordPress, WooCommerce)
 *   Contact Form 7→ wpcf7_spam (CF7's spam handling; Flamingo keeps it if installed)
 *   WPForms       → submission refused with a form error
 *   Gravity Forms → gform_entry_is_spam (entry kept under Spam)
 *   Elementor Pro → validation error on the form
 *   Fluent Forms  → validation error on the form
 *
 * Every adapter is a no-op unless its form plugin is active and the site owner
 * has it ticked under Settings → AI Privacy Center → Spam protection.
 *
 * 1.12.0: when GraceGuard is active for the site, submissions that pass the
 * free checks are also screened by the platform (class-pgcc-graceguard.php).
 * HOLD shows the visitor normal success and holds the notification for
 * review; SPAM goes through the same spam mechanism as above. Comments use
 * Pending, Gravity Forms its Spam folder; the others keep a copy under
 * Settings → Held messages.
 *
 * Parameters beyond the first are optional on purpose: if a form plugin's
 * version passes fewer arguments than documented, the worst case is a missed
 * catch, never a broken form.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

// The checks below read the submitted fields of PUBLIC forms (logged-out
// visitors), inside each form plugin's own submission hooks; the form plugin
// verifies its own nonce. A nonce is not something a spam check can require.
// phpcs:disable WordPress.Security.NonceVerification.Missing

/** Generic message for refusals. Deliberately vague: it must not coach bots. */
function pgcc_antispam_refusal_message() {
    return (string) apply_filters(
        'pgcc_antispam_message',
        __( 'Sorry, your submission could not be sent. Please wait a moment and try again.', 'puregrace-consent-connector' )
    );
}

/** GraceGuard verdict for a submission that passed the free checks ('ALLOW' if GraceGuard isn't loaded). */
function pgcc_antispam_gg( $slug, $form_id, $data, $notify_to = '' ) {
    return function_exists( 'pgcc_gg_screen' ) ? pgcc_gg_screen( $slug, $form_id, $data, $notify_to ) : 'ALLOW';
}

/** label => value pairs, keeping duplicate labels apart ("Phone", "Phone (2)"). */
function pgcc_antispam_labeled( $pairs ) {
    $out = array();
    foreach ( $pairs as $pair ) {
        $label = trim( (string) $pair[0] );
        $label = '' === $label ? 'Field' : $label;
        $key   = $label;
        for ( $n = 2; isset( $out[ $key ] ); $n++ ) {
            $key = $label . ' (' . $n . ')';
        }
        $out[ $key ] = $pair[1];
    }
    return $out;
}

/**
 * First plain email address in a recipient setting ("a@x.com, b@y.com"),
 * with {admin_email} / {wp.admin_email} resolved. '' when there is none (the
 * release then falls back to the site admin).
 */
function pgcc_antispam_first_email( $setting ) {
    $setting = str_replace( array( '{admin_email}', '{wp.admin_email}' ), (string) get_option( 'admin_email' ), (string) $setting );
    foreach ( preg_split( '/[\s,;]+/', $setting ) as $part ) {
        $part = trim( $part );
        if ( '' !== $part && false === strpos( $part, '{' ) && false === strpos( $part, '[' ) && preg_match( '/^[^@\s]+@[^@\s]+\.[^@\s]+$/', $part ) ) {
            return $part;
        }
    }
    return '';
}

/** The email address a Fluent form's first enabled email notification goes to. */
function pgcc_antispam_fluent_notify_to( $form_id ) {
    global $wpdb;
    if ( ! $form_id || ! is_object( $wpdb ) || ! method_exists( $wpdb, 'get_col' ) ) {
        return '';
    }
    $table = $wpdb->prefix . 'fluentform_form_meta';
    // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name is the plugin's own prefixed table.
    $rows = $wpdb->get_col( $wpdb->prepare( "SELECT value FROM {$table} WHERE form_id = %d AND meta_key = 'notifications' ORDER BY id ASC", (int) $form_id ) );
    foreach ( (array) $rows as $json ) {
        $n = json_decode( (string) $json, true );
        if ( ! is_array( $n ) || empty( $n['enabled'] ) || empty( $n['sendTo']['email'] ) ) {
            continue;
        }
        if ( isset( $n['sendTo']['type'] ) && 'email' !== $n['sendTo']['type'] ) {
            continue;
        }
        $to = pgcc_antispam_first_email( (string) $n['sendTo']['email'] );
        if ( '' !== $to ) {
            return $to;
        }
    }
    return '';
}

/** Run the check for an integration; records and returns the result. */
function pgcc_antispam_run( $slug, $data, $form_key ) {
    if ( ! pgcc_antispam_integration_enabled( $slug ) ) {
        return array( 'spam' => false, 'reason' => 'off' );
    }
    $r = pgcc_antispam_check( $data, $form_key );
    if ( $r['spam'] ) {
        pgcc_antispam_record( $slug, $r['reason'] );
    }
    return $r;
}

// ---- WordPress comments ------------------------------------------------------

add_filter( 'pre_comment_approved', 'pgcc_antispam_comment', 20, 2 );
function pgcc_antispam_comment( $approved, $commentdata = array() ) {
    if ( 'spam' === $approved || 'trash' === $approved || is_wp_error( $approved ) ) {
        return $approved;
    }
    $type = isset( $commentdata['comment_type'] ) ? $commentdata['comment_type'] : '';
    // Pingbacks/trackbacks and comments not posted through a front-end form
    // (REST, XML-RPC, imports) have no page token to check.
    if ( in_array( $type, array( 'pingback', 'trackback' ), true ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) ) {
        return $approved;
    }
    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- reading our own anti-spam fields; core handles the comment nonce.
    $post_id = isset( $commentdata['comment_post_ID'] ) ? (int) $commentdata['comment_post_ID'] : 0;
    $r = pgcc_antispam_run( 'comments', $_POST, 'comment:' . $post_id );
    if ( $r['spam'] ) {
        return 'spam';
    }
    $get = function ( $k ) use ( $commentdata ) {
        return isset( $commentdata[ $k ] ) ? (string) $commentdata[ $k ] : '';
    };
    $gg = pgcc_antispam_gg( 'comments', $post_id, array(
        'comment' => $get( 'comment_content' ),
        'email'   => $get( 'comment_author_email' ),
        'name'    => $get( 'comment_author' ),
        'website' => $get( 'comment_author_url' ),
    ) );
    if ( 'SPAM' === $gg ) {
        return 'spam';
    }
    if ( 'HOLD' === $gg && 1 === (int) $approved ) {
        return 0; // Comments → Pending: WordPress's own review queue.
    }
    return $approved;
}

// ---- Registration (WordPress core + WooCommerce) -------------------------------

add_filter( 'registration_errors', 'pgcc_antispam_registration', 20, 1 );
function pgcc_antispam_registration( $errors ) {
    // phpcs:ignore WordPress.Security.NonceVerification.Missing
    $r = pgcc_antispam_run( 'registration', $_POST, 'register:wp' );
    if ( ! $r['spam'] && 'SPAM' === pgcc_antispam_gg( 'registration', 'wp', $_POST ) ) {
        $r['spam'] = true;
    }
    if ( $r['spam'] && is_wp_error( $errors ) ) {
        $errors->add( 'pgcc_antispam', pgcc_antispam_refusal_message() );
    }
    return $errors;
}

add_filter( 'woocommerce_registration_errors', 'pgcc_antispam_wc_registration', 20, 1 );
function pgcc_antispam_wc_registration( $errors ) {
    // phpcs:ignore WordPress.Security.NonceVerification.Missing
    $r = pgcc_antispam_run( 'registration', $_POST, 'register:wc' );
    if ( ! $r['spam'] && 'SPAM' === pgcc_antispam_gg( 'registration', 'wc', $_POST ) ) {
        $r['spam'] = true;
    }
    if ( $r['spam'] && is_wp_error( $errors ) ) {
        $errors->add( 'pgcc_antispam', pgcc_antispam_refusal_message() );
    }
    return $errors;
}

// ---- Contact Form 7 ----------------------------------------------------------

add_filter( 'wpcf7_spam', 'pgcc_antispam_cf7', 20, 2 );
function pgcc_antispam_cf7( $spam, $submission = null ) {
    if ( $spam ) {
        return $spam;
    }
    $form_id = ( is_object( $submission ) && method_exists( $submission, 'get_contact_form' ) && $submission->get_contact_form() )
        ? (int) $submission->get_contact_form()->id()
        : 0;
    // phpcs:ignore WordPress.Security.NonceVerification.Missing
    $r = pgcc_antispam_run( 'cf7', $_POST, 'cf7:' . $form_id );
    if ( ! $r['spam'] ) {
        // HOLD: not spam to CF7, so the visitor sees "sent"; the mail is held
        // back (wpcf7_skip_mail) and a copy kept under Settings → Held messages.
        if ( 'SPAM' === pgcc_antispam_gg( 'cf7', $form_id, $_POST, pgcc_antispam_cf7_recipient( $submission ) ) ) {
            $r = array( 'spam' => true, 'reason' => 'gg_spam' );
        }
    }
    if ( $r['spam'] && is_object( $submission ) && method_exists( $submission, 'add_spam_log' ) ) {
        $submission->add_spam_log( array(
            'agent'  => 'pgcc',
            'reason' => pgcc_antispam_reason_text( $r['reason'] ),
        ) );
    }
    return $r['spam'] ? true : $spam;
}

/** Where this CF7 form would have sent its notification (mail tags resolved when CF7 can). */
function pgcc_antispam_cf7_recipient( $submission ) {
    if ( ! is_object( $submission ) || ! method_exists( $submission, 'get_contact_form' ) || ! $submission->get_contact_form() ) {
        return '';
    }
    $mail = $submission->get_contact_form()->prop( 'mail' );
    $to   = is_array( $mail ) && isset( $mail['recipient'] ) ? (string) $mail['recipient'] : '';
    if ( '' !== $to && function_exists( 'wpcf7_mail_replace_tags' ) ) {
        $to = (string) wpcf7_mail_replace_tags( $to );
    }
    return $to;
}

// ---- WPForms -----------------------------------------------------------------

add_action( 'wpforms_process_before', 'pgcc_antispam_wpforms', 20, 2 );
function pgcc_antispam_wpforms( $entry = array(), $form_data = array() ) {
    $form_id = isset( $form_data['id'] ) ? (int) $form_data['id'] : 0;
    // phpcs:ignore WordPress.Security.NonceVerification.Missing
    $r = pgcc_antispam_run( 'wpforms', $_POST, 'wpforms:' . $form_id );
    if ( ! $r['spam'] ) {
        $pairs = array();
        $vals  = isset( $entry['fields'] ) && is_array( $entry['fields'] ) ? $entry['fields'] : array();
        foreach ( $vals as $fid => $val ) {
            $label   = isset( $form_data['fields'][ $fid ]['label'] ) ? $form_data['fields'][ $fid ]['label'] : 'Field ' . $fid;
            $pairs[] = array( $label, $val );
        }
        $notify = isset( $form_data['settings']['notifications'][1]['email'] ) ? (string) $form_data['settings']['notifications'][1]['email'] : '';
        $notify = str_replace( '{admin_email}', (string) get_option( 'admin_email' ), $notify );
        // HOLD: WPForms carries on and shows its confirmation; its emails for
        // this request are held back (pre_wp_mail). Unverified on a live
        // WPForms install — if they still go out, the owner simply gets the lead.
        if ( 'SPAM' === pgcc_antispam_gg( 'wpforms', $form_id, pgcc_antispam_labeled( $pairs ), $notify ) ) {
            $r = array( 'spam' => true, 'reason' => 'gg_spam' );
        }
    }
    if ( $r['spam'] ) {
        $process = pgcc_antispam_wpforms_process();
        if ( $process ) {
            $process->errors[ $form_id ]['header'] = pgcc_antispam_refusal_message();
        }
    }
}

/**
 * WPForms' form processor. WPForms 1.8+ loads it on demand through
 * wpforms()->obj( 'process' ); isset( wpforms()->process ) is false there
 * (no __isset), which silently let flagged submissions through (found on a
 * live WPForms 2.0.2 install, 6 Nov 2026).
 */
function pgcc_antispam_wpforms_process() {
    if ( ! function_exists( 'wpforms' ) ) {
        return null;
    }
    $w = wpforms();
    if ( is_object( $w ) && method_exists( $w, 'obj' ) ) {
        $p = $w->obj( 'process' );
        if ( is_object( $p ) ) {
            return $p;
        }
    }
    if ( is_object( $w ) && property_exists( $w, 'process' ) && is_object( $w->process ) ) {
        return $w->process;
    }
    return null;
}

// ---- Gravity Forms -----------------------------------------------------------

add_filter( 'gform_entry_is_spam', 'pgcc_antispam_gravity', 20, 3 );
function pgcc_antispam_gravity( $is_spam = false, $form = array(), $entry = array() ) {
    if ( $is_spam ) {
        return $is_spam;
    }
    $form_id = isset( $form['id'] ) ? (int) $form['id'] : 0;
    // phpcs:ignore WordPress.Security.NonceVerification.Missing
    $r = pgcc_antispam_run( 'gravityforms', $_POST, 'gf:' . $form_id );
    if ( ! $r['spam'] ) {
        $pairs = array();
        $gf_fields = isset( $form['fields'] ) && is_array( $form['fields'] ) ? $form['fields'] : array();
        foreach ( $gf_fields as $f ) {
            $fid   = is_object( $f ) ? ( isset( $f->id ) ? $f->id : null ) : ( isset( $f['id'] ) ? $f['id'] : null );
            $label = is_object( $f ) ? ( isset( $f->label ) ? $f->label : '' ) : ( isset( $f['label'] ) ? $f['label'] : '' );
            if ( null === $fid || ! is_array( $entry ) ) {
                continue;
            }
            if ( isset( $entry[ (string) $fid ] ) && '' !== (string) $entry[ (string) $fid ] ) {
                $pairs[] = array( $label, $entry[ (string) $fid ] );
                continue;
            }
            // Composite fields (Name, Address) store parts as "1.3", "1.6", …
            $parts = array();
            foreach ( $entry as $ek => $ev ) {
                if ( 0 === strpos( (string) $ek, $fid . '.' ) && is_scalar( $ev ) && '' !== (string) $ev ) {
                    $parts[] = (string) $ev;
                }
            }
            if ( $parts ) {
                $pairs[] = array( $label, implode( ' ', $parts ) );
            }
        }
        // HOLD and SPAM both go to Gravity Forms' own Spam folder (entry kept).
        $gg = pgcc_antispam_gg( 'gravityforms', $form_id, $pairs ? pgcc_antispam_labeled( $pairs ) : $_POST );
        if ( 'ALLOW' !== $gg ) {
            $r = array( 'spam' => true, 'reason' => 'SPAM' === $gg ? 'gg_spam' : 'gg_hold' );
        }
    }
    if ( $r['spam'] && class_exists( 'GFCommon' ) && method_exists( 'GFCommon', 'set_spam_filter' ) ) {
        GFCommon::set_spam_filter( $form_id, 'AI Privacy Center', pgcc_antispam_reason_text( $r['reason'] ) );
    }
    return $r['spam'] ? true : $is_spam;
}

// ---- Elementor Pro forms -----------------------------------------------------

add_action( 'elementor_pro/forms/validation', 'pgcc_antispam_elementor', 20, 2 );
function pgcc_antispam_elementor( $record = null, $ajax_handler = null ) {
    $form_id = ( is_object( $record ) && method_exists( $record, 'get_form_settings' ) ) ? (string) $record->get_form_settings( 'id' ) : '';
    // phpcs:ignore WordPress.Security.NonceVerification.Missing
    $r = pgcc_antispam_run( 'elementor', $_POST, 'elementor:' . $form_id );
    if ( ! $r['spam'] ) {
        $pairs = array();
        $ef    = ( is_object( $record ) && method_exists( $record, 'get' ) ) ? $record->get( 'fields' ) : array();
        foreach ( is_array( $ef ) ? $ef : array() as $fid => $f ) {
            if ( is_array( $f ) && isset( $f['value'] ) ) {
                $pairs[] = array( isset( $f['title'] ) && '' !== $f['title'] ? $f['title'] : $fid, $f['value'] );
            }
        }
        // HOLD: Elementor carries on and shows success; this request's emails
        // are held back (pre_wp_mail). Unverified on a live Elementor Pro site.
        // "Not spam" re-sends to the form's own Email To, not the site admin.
        $notify = ( is_object( $record ) && method_exists( $record, 'get_form_settings' ) ) ? pgcc_antispam_first_email( (string) $record->get_form_settings( 'email_to' ) ) : '';
        if ( 'SPAM' === pgcc_antispam_gg( 'elementor', $form_id, $pairs ? pgcc_antispam_labeled( $pairs ) : $_POST, $notify ) ) {
            $r = array( 'spam' => true, 'reason' => 'gg_spam' );
        }
    }
    if ( $r['spam'] && is_object( $ajax_handler ) && method_exists( $ajax_handler, 'add_error_message' ) ) {
        $ajax_handler->add_error_message( pgcc_antispam_refusal_message() );
        if ( method_exists( $ajax_handler, 'add_error' ) ) {
            // A form-level error stops the submission; there is no field to attach it to.
            $ajax_handler->add_error( '__pgcc_antispam', pgcc_antispam_refusal_message() );
        }
    }
}

// ---- Fluent Forms ------------------------------------------------------------

add_filter( 'fluentform/validation_errors', 'pgcc_antispam_fluent', 20, 4 );
function pgcc_antispam_fluent( $errors = array(), $form_data = array(), $form = null, $fields = array() ) {
    $form_id = ( is_object( $form ) && isset( $form->id ) ) ? (int) $form->id : 0;
    // Fluent Forms posts the form as a serialized string ($_POST['data']).
    // The $form_data it hands this filter holds only the form's own fields:
    // Fluent 6.x drops unknown inputs, including our hidden ones, which made
    // every real submission fail as "no token" (found on a live Fluent Forms
    // 6.2.1 install, 6 Nov 2026). Read our fields from the raw string.
    $check = is_array( $form_data ) ? $form_data : array();
    foreach ( pgcc_antispam_fluent_raw_fields() as $k => $v ) {
        if ( ! isset( $check[ $k ] ) ) {
            $check[ $k ] = $v;
        }
    }
    $r = pgcc_antispam_run( 'fluentforms', $check, 'fluent:' . $form_id );
    // HOLD: Fluent carries on; this request's emails are held back
    // (pre_wp_mail). Unverified on a live Fluent Forms site — if Fluent sends
    // notifications in a background job, they still go out (owner gets the lead).
    if ( ! $r['spam'] && 'SPAM' === pgcc_antispam_gg( 'fluentforms', $form_id, is_array( $form_data ) ? $form_data : array(), pgcc_antispam_fluent_notify_to( $form_id ) ) ) {
        $r = array( 'spam' => true, 'reason' => 'gg_spam' );
    }
    if ( $r['spam'] ) {
        if ( ! is_array( $errors ) ) {
            $errors = array();
        }
        $errors['pgcc_antispam'] = array( pgcc_antispam_refusal_message() );
    }
    return $errors;
}

/** Our hidden fields (and Turnstile's) from Fluent's serialized $_POST['data']. */
function pgcc_antispam_fluent_raw_fields() {
    // phpcs:ignore WordPress.Security.NonceVerification.Missing -- public form; Fluent verifies its own nonce.
    if ( ! isset( $_POST['data'] ) || ! is_string( $_POST['data'] ) ) {
        return array();
    }
    $raw = array();
    parse_str( wp_unslash( $_POST['data'] ), $raw ); // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
    $out = array();
    foreach ( array( 'pgcc_hp_website', 'pgcc_as_t', 'pgcc_as_s', 'pgcc_as_n', 'cf-turnstile-response' ) as $k ) {
        if ( isset( $raw[ $k ] ) && is_scalar( $raw[ $k ] ) ) {
            $out[ $k ] = (string) $raw[ $k ];
        }
    }
    return $out;
}

// phpcs:enable WordPress.Security.NonceVerification.Missing
