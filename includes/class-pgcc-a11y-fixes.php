<?php
/**
 * PureGrace Consent Connector — Accessibility Monitor: apply / roll back content fixes.
 *
 * Two REST endpoints the platform calls with the site's WordPress application
 * password (the same application-password auth the platform already uses for
 * policy push via wp/v2; permission = edit_posts and
 * edit_post on the target):
 *
 *   POST /wp-json/pgcc/v1/a11y/apply
 *        { pageUrl, fixType: IMG_ALT|LINK_TEXT|EMPTY_HEADING, originalHtml, newHtml, attr?, value? }
 *        → { success, postId, revisionId, attachmentId?, previousAlt? }
 *   POST /wp-json/pgcc/v1/a11y/rollback
 *        { postId, revisionId, attachmentId?, previousAlt? }
 *        → { success }
 *
 * How a change lands: the platform sends the RENDERED element it scanned; the
 * stored post_content is the unrendered source (block comments, no srcset,
 * different attribute order). So we never string-replace the rendered HTML.
 * We locate the element in post_content by a stable key — the image's file
 * name for IMG_ALT, href + visible text for LINK_TEXT, tag + emptiness for
 * EMPTY_HEADING — and rewrite only that attribute/text. wp_update_post()
 * records a revision, which is the rollback. For an uploaded image we also
 * update the attachment's alt meta so the Media Library and other pages pick
 * it up (and we return the previous value so rollback restores it).
 *
 * Nothing here injects anything into the public page at request time.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

add_action( 'rest_api_init', 'pgcc_a11y_register_fix_endpoints' );
function pgcc_a11y_register_fix_endpoints() {
    register_rest_route( 'pgcc/v1', '/a11y/apply', array(
        'methods'             => 'POST',
        'callback'            => 'pgcc_a11y_handle_apply',
        'permission_callback' => function () { return current_user_can( 'edit_posts' ); },
    ) );
    register_rest_route( 'pgcc/v1', '/a11y/rollback', array(
        'methods'             => 'POST',
        'callback'            => 'pgcc_a11y_handle_rollback',
        'permission_callback' => function () { return current_user_can( 'edit_posts' ); },
    ) );
}

function pgcc_a11y_err( $code, $msg, $status = 400 ) {
    return new WP_Error( $code, $msg, array( 'status' => $status ) );
}

function pgcc_a11y_attr( $html, $name ) {
    if ( preg_match( '/\b' . preg_quote( $name, '/' ) . '\s*=\s*("([^"]*)"|\'([^\']*)\')/i', $html, $m ) ) {
        return isset( $m[2] ) && '' !== $m[2] ? $m[2] : ( isset( $m[3] ) ? $m[3] : '' );
    }
    return null;
}

/** Image file identity: basename without a -WxH size suffix or extension. */
function pgcc_a11y_image_key( $src ) {
    $path = wp_parse_url( $src, PHP_URL_PATH );
    $base = $path ? basename( $path ) : $src;
    $base = preg_replace( '/-\d+x\d+(?=\.[a-z0-9]+$)/i', '', $base );
    return strtolower( $base );
}

function pgcc_a11y_handle_apply( WP_REST_Request $req ) {
    $page_url = esc_url_raw( (string) $req->get_param( 'pageUrl' ) );
    $type     = (string) $req->get_param( 'fixType' );
    $orig     = (string) $req->get_param( 'originalHtml' );
    $value    = $req->get_param( 'value' );
    $value    = null === $value ? null : (string) $value;

    if ( ! $page_url || ! $orig || ! in_array( $type, array( 'IMG_ALT', 'LINK_TEXT', 'EMPTY_HEADING' ), true ) ) {
        return pgcc_a11y_err( 'bad_request', 'pageUrl, fixType and originalHtml are required.' );
    }
    $post_id = url_to_postid( $page_url );
    if ( ! $post_id ) {
        return pgcc_a11y_err( 'not_found', 'No post or page matches that URL. The element may live in a template, widget or theme, which this fix path does not edit.', 404 );
    }
    if ( ! current_user_can( 'edit_post', $post_id ) ) {
        return pgcc_a11y_err( 'forbidden', 'Not allowed to edit this post.', 403 );
    }
    $post = get_post( $post_id );
    if ( ! $post ) {
        return pgcc_a11y_err( 'not_found', 'Post not found.', 404 );
    }
    $content  = $post->post_content;
    $new      = null;
    $att_id   = null;
    $prev_alt = null;

    if ( 'IMG_ALT' === $type ) {
        $src = pgcc_a11y_attr( $orig, 'src' );
        if ( ! $src ) {
            return pgcc_a11y_err( 'no_src', 'The scanned image has no src attribute.' );
        }
        $key = pgcc_a11y_image_key( $src );
        $alt = null === $value ? '' : wp_strip_all_tags( $value );
        // Find the <img …> in post_content whose src shares the file identity.
        $count = 0;
        $new   = preg_replace_callback( '/<img\b[^>]*>/i', function ( $m ) use ( $key, $alt, &$count ) {
            if ( $count > 0 ) {
                return $m[0];
            }
            $tag_src = pgcc_a11y_attr( $m[0], 'src' );
            if ( ! $tag_src || pgcc_a11y_image_key( $tag_src ) !== $key ) {
                return $m[0];
            }
            $count++;
            $tag = $m[0];
            if ( preg_match( '/\balt\s*=\s*("[^"]*"|\'[^\']*\')/i', $tag ) ) {
                return preg_replace( '/\balt\s*=\s*("[^"]*"|\'[^\']*\')/i', 'alt="' . esc_attr( $alt ) . '"', $tag, 1 );
            }
            return preg_replace( '/<img\b/i', '<img alt="' . esc_attr( $alt ) . '"', $tag, 1 );
        }, $content );
        if ( 0 === $count ) {
            // Not in post_content: may be the featured image or a theme element. If it is an
            // uploaded attachment we can still fix the Media Library alt, which the theme renders.
            $att_id = pgcc_a11y_attachment_id_from_html( $orig, $src );
            if ( ! $att_id ) {
                return pgcc_a11y_err( 'not_in_content', 'The image is not in this page\'s editable content (it may come from the theme or a widget).', 409 );
            }
            $new = $content; // unchanged content; alt meta carries the fix
        } else {
            $att_id = pgcc_a11y_attachment_id_from_html( $orig, $src );
        }
        if ( $att_id ) {
            $prev_alt = get_post_meta( $att_id, '_wp_attachment_image_alt', true );
            update_post_meta( $att_id, '_wp_attachment_image_alt', $alt );
        }
    } elseif ( 'LINK_TEXT' === $type ) {
        $href = pgcc_a11y_attr( $orig, 'href' );
        $text = null === $value ? '' : wp_strip_all_tags( $value );
        if ( ! $href || '' === $text ) {
            return pgcc_a11y_err( 'bad_request', 'A link fix needs the original href and new text.' );
        }
        $old_text = trim( wp_strip_all_tags( $orig ) );
        $count    = 0;
        $new      = preg_replace_callback( '/<a\b([^>]*)>([\s\S]*?)<\/a>/i', function ( $m ) use ( $href, $old_text, $text, &$count ) {
            if ( $count > 0 ) {
                return $m[0];
            }
            $tag_href = pgcc_a11y_attr( '<a' . $m[1] . '>', 'href' );
            if ( ! $tag_href || untrailingslashit( $tag_href ) !== untrailingslashit( $href ) ) {
                return $m[0];
            }
            $inner_text = trim( wp_strip_all_tags( $m[2] ) );
            // Match the same link: identical visible text, or both empty (icon/image links).
            if ( $inner_text !== $old_text ) {
                return $m[0];
            }
            $count++;
            // Keep a leading image/icon, replace the visible text.
            $keep = '';
            if ( preg_match( '/<(img|svg)\b[\s\S]*?(\/>|<\/svg>)/i', $m[2], $im ) ) {
                $keep = $im[0];
            }
            return '<a' . $m[1] . '>' . $keep . esc_html( $text ) . '</a>';
        }, $content );
        if ( 0 === $count ) {
            return pgcc_a11y_err( 'not_in_content', 'That link is not in this page\'s editable content (it may be in a menu, widget or theme).', 409 );
        }
    } else { // EMPTY_HEADING
        $tag   = strtolower( preg_match( '/<(h[1-6])\b/i', $orig, $hm ) ? $hm[1] : 'h2' );
        $count = 0;
        $new   = preg_replace_callback( '/<' . $tag . '\b([^>]*)>([\s\S]*?)<\/' . $tag . '>/i', function ( $m ) use ( $tag, $value, &$count ) {
            if ( $count > 0 || '' !== trim( wp_strip_all_tags( $m[2] ) ) ) {
                return $m[0];
            }
            $count++;
            if ( null === $value || '' === $value ) {
                return ''; // remove the empty heading
            }
            return '<' . $tag . $m[1] . '>' . esc_html( wp_strip_all_tags( $value ) ) . '</' . $tag . '>';
        }, $content );
        if ( 0 === $count ) {
            return pgcc_a11y_err( 'not_in_content', 'No empty ' . $tag . ' found in this page\'s editable content.', 409 );
        }
    }

    $revision_id = null;
    if ( null !== $new && $new !== $content ) {
        // Snapshot the PRE-change content as a revision first (wp_save_post_revision
        // saves the current post if it differs from the newest revision; if it already
        // matches, the newest revision IS the pre-change state). That id is the rollback.
        if ( ! function_exists( 'wp_save_post_revision' ) ) {
            require_once ABSPATH . 'wp-includes/revision.php';
        }
        $snap = wp_save_post_revision( $post_id );
        if ( is_int( $snap ) && $snap > 0 ) {
            $revision_id = $snap;
        } else {
            $revs = wp_get_post_revisions( $post_id, array( 'numberposts' => 1 ) );
            if ( $revs ) {
                $revision_id = (int) array_shift( $revs )->ID;
            }
        }
        if ( ! $revision_id ) {
            return pgcc_a11y_err( 'no_revision', 'Could not snapshot the page before changing it (revisions may be disabled). Nothing was changed.', 409 );
        }
        $r = wp_update_post( array( 'ID' => $post_id, 'post_content' => $new ), true );
        if ( is_wp_error( $r ) ) {
            return $r;
        }
    }

    return rest_ensure_response( array(
        'success'      => true,
        'postId'       => $post_id,
        'revisionId'   => $revision_id,
        'attachmentId' => $att_id,
        'previousAlt'  => $prev_alt,
    ) );
}

function pgcc_a11y_attachment_id_from_html( $html, $src ) {
    if ( preg_match( '/\bwp-image-(\d+)\b/', $html, $m ) ) {
        return (int) $m[1];
    }
    $id = attachment_url_to_postid( $src );
    if ( ! $id ) {
        // Size-suffixed URLs (image-300x200.jpg) don't resolve; strip the suffix.
        $id = attachment_url_to_postid( preg_replace( '/-\d+x\d+(?=\.[a-z0-9]+$)/i', '', $src ) );
    }
    return $id ? (int) $id : null;
}

function pgcc_a11y_handle_rollback( WP_REST_Request $req ) {
    $post_id     = (int) $req->get_param( 'postId' );
    $revision_id = $req->get_param( 'revisionId' );
    $att_id      = $req->get_param( 'attachmentId' );
    $prev_alt    = $req->get_param( 'previousAlt' );

    if ( ! $post_id || ! current_user_can( 'edit_post', $post_id ) ) {
        return pgcc_a11y_err( 'forbidden', 'Not allowed to edit this post.', 403 );
    }
    if ( $revision_id ) {
        $rev = wp_get_post_revision( (int) $revision_id );
        if ( ! $rev || (int) $rev->post_parent !== $post_id ) {
            return pgcc_a11y_err( 'bad_revision', 'Revision does not belong to this post.' );
        }
        $r = wp_restore_post_revision( (int) $revision_id );
        if ( ! $r ) {
            return pgcc_a11y_err( 'restore_failed', 'WordPress could not restore the revision.', 500 );
        }
    }
    if ( $att_id ) {
        update_post_meta( (int) $att_id, '_wp_attachment_image_alt', null === $prev_alt ? '' : (string) $prev_alt );
    }
    return rest_ensure_response( array( 'success' => true ) );
}
