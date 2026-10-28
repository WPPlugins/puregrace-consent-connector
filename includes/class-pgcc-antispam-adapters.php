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
 * Parameters beyond the first are optional on purpose: if a form plugin's
 * version passes fewer arguments than documented, the worst case is a missed
 * catch, never a broken form.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

/** Generic message for refusals. Deliberately vague: it must not coach bots. */
function pgcc_antispam_refusal_message() {
    return (string) apply_filters(
        'pgcc_antispam_message',
        __( 'Sorry, your submission could not be sent. Please wait a moment and try again.', 'puregrace-consent-connector' )
    );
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
    $r = pgcc_antispam_run( 'comments', $_POST, 'comment:' . ( isset( $commentdata['comment_post_ID'] ) ? (int) $commentdata['comment_post_ID'] : 0 ) );
    return $r['spam'] ? 'spam' : $approved;
}

// ---- Registration (WordPress core + WooCommerce) -------------------------------

add_filter( 'registration_errors', 'pgcc_antispam_registration', 20, 1 );
function pgcc_antispam_registration( $errors ) {
    // phpcs:ignore WordPress.Security.NonceVerification.Missing
    $r = pgcc_antispam_run( 'registration', $_POST, 'register:wp' );
    if ( $r['spam'] && is_wp_error( $errors ) ) {
        $errors->add( 'pgcc_antispam', pgcc_antispam_refusal_message() );
    }
    return $errors;
}

add_filter( 'woocommerce_registration_errors', 'pgcc_antispam_wc_registration', 20, 1 );
function pgcc_antispam_wc_registration( $errors ) {
    // phpcs:ignore WordPress.Security.NonceVerification.Missing
    $r = pgcc_antispam_run( 'registration', $_POST, 'register:wc' );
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
    if ( $r['spam'] && is_object( $submission ) && method_exists( $submission, 'add_spam_log' ) ) {
        $submission->add_spam_log( array(
            'agent'  => 'pgcc',
            'reason' => pgcc_antispam_reason_text( $r['reason'] ),
        ) );
    }
    return $r['spam'] ? true : $spam;
}

// ---- WPForms -----------------------------------------------------------------

add_action( 'wpforms_process_before', 'pgcc_antispam_wpforms', 20, 2 );
function pgcc_antispam_wpforms( $entry = array(), $form_data = array() ) {
    $form_id = isset( $form_data['id'] ) ? (int) $form_data['id'] : 0;
    // phpcs:ignore WordPress.Security.NonceVerification.Missing
    $r = pgcc_antispam_run( 'wpforms', $_POST, 'wpforms:' . $form_id );
    if ( $r['spam'] && function_exists( 'wpforms' ) && isset( wpforms()->process ) ) {
        wpforms()->process->errors[ $form_id ]['header'] = pgcc_antispam_refusal_message();
    }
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
    // Fluent Forms posts the form as a serialized string; it hands us the
    // parsed fields here, which include our hidden inputs.
    $r = pgcc_antispam_run( 'fluentforms', is_array( $form_data ) ? $form_data : array(), 'fluent:' . $form_id );
    if ( $r['spam'] ) {
        if ( ! is_array( $errors ) ) {
            $errors = array();
        }
        $errors['pgcc_antispam'] = array( pgcc_antispam_refusal_message() );
    }
    return $errors;
}
