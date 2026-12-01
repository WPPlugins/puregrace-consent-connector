<?php
/**
 * PureGrace Consent Connector — Accessibility Monitor: server-side fix rules (Bucket B).
 *
 * Theme and plugin issues (missing alt on the header logo, icon links with no
 * name, iframes with no title, missing lang, no skip link, low-contrast theme
 * text, unlabeled form fields) live in markup the site owner does not edit.
 * This file applies approved fixes to the HTML the server sends — inside the
 * plugin's existing output buffer, after the tracker neutralizer — so the fix
 * is in the document itself, not a client-side script. It is NOT an overlay:
 * nothing runs in the visitor's browser, and a rule only ever
 *   (a) sets a whitelisted attribute on elements matching a stable signature,
 *   (b) injects a small, validated CSS block, or
 *   (c) inserts a skip link as the first focusable element.
 * Parent theme files are never touched; theme updates do not remove rules.
 *
 * Storage: option `pgcc_a11y_rules` (array of rules). REST, authenticated with
 * the site's application password (manage_options):
 *   GET    /wp-json/pgcc/v1/a11y/rules
 *   POST   /wp-json/pgcc/v1/a11y/rules          { op, match?, attr?, value?, css? } → { success, ruleId }
 *   DELETE /wp-json/pgcc/v1/a11y/rules/{id}     → { success }
 * Every change purges the known page caches (same helper the neutralizer uses).
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class PGCC_A11y_Rules {

    const OPTION   = 'pgcc_a11y_rules';
    const MAX      = 200;
    // CSS rules cost a few bytes each in one <style> block; the other kinds each
    // run a pattern over the whole page. So CSS gets a higher ceiling (a site
    // with ~900 pages built in a page builder reached 200 with fixes still
    // waiting, 2026-11-17), bounded by total size as well as count.
    const MAX_CSS       = 600;
    const MAX_CSS_BYTES = 150000;
    const ATTRS    = array( 'alt', 'aria-label', 'aria-labelledby', 'aria-hidden', 'title', 'role', 'lang', 'tabindex', 'aria-describedby' );
    /**
     * Attributes a remove_attr rule may take off an element: any aria-* plus a
     * short list. Never id, class, href, src, style, on* or data-*: removing
     * those can change what the page does or how it looks.
     */
    const REMOVABLE = array( 'role', 'autocomplete', 'lang', 'xml:lang', 'headers', 'tabindex' );
    const CSS_PROPS = array( 'color', 'background-color', 'outline', 'outline-offset', 'outline-color', 'outline-width', 'outline-style', 'text-decoration', 'font-size', 'min-width', 'min-height', 'padding', 'line-height', 'opacity', 'box-shadow' );

    public static function rules() {
        $r = get_option( self::OPTION, array() );
        return is_array( $r ) ? $r : array();
    }

    /** Validate a rule from the API. Returns the clean rule or a WP_Error. */
    public static function validate( array $in ) {
        $op = isset( $in['op'] ) ? (string) $in['op'] : '';
        if ( ! in_array( $op, array( 'set_attr', 'remove_attr', 'fix_viewport', 'ensure_title', 'css', 'skip_link', 'hide_hollow_links', 'name_from_text', 'label_to_control' ), true ) ) {
            return new WP_Error( 'bad_op', 'Unknown rule op.', array( 'status' => 400 ) );
        }
        $rule = array( 'op' => $op );
        if ( 'set_attr' === $op || 'remove_attr' === $op ) {
            $m = isset( $in['match'] ) && is_array( $in['match'] ) ? $in['match'] : array();
            $tag = isset( $m['tag'] ) ? strtolower( preg_replace( '/[^a-z0-9]/i', '', (string) $m['tag'] ) ) : '';
            if ( '' === $tag ) {
                return new WP_Error( 'bad_match', 'match.tag is required.', array( 'status' => 400 ) );
            }
            $match = array( 'tag' => $tag );
            foreach ( array( 'id', 'href', 'src', 'name' ) as $k ) {
                if ( ! empty( $m[ $k ] ) ) {
                    $match[ $k ] = substr( (string) $m[ $k ], 0, 500 );
                }
            }
            if ( ! empty( $m['class'] ) ) {
                $tokens = preg_split( '/\s+/', trim( (string) $m['class'] ) );
                $tokens = array_values( array_filter( array_map( 'sanitize_html_class', $tokens ) ) );
                if ( $tokens ) {
                    $match['class'] = array_slice( $tokens, 0, 12 );
                }
            }
            // The html element needs no signature; everything else needs at least one.
            if ( 'html' !== $tag && count( $match ) < 2 ) {
                return new WP_Error( 'bad_match', 'A set_attr rule needs an id, class, href, src or name to match on.', array( 'status' => 400 ) );
            }
            $attr = isset( $in['attr'] ) ? strtolower( (string) $in['attr'] ) : '';
            if ( 'remove_attr' === $op ) {
                if ( ! self::removable( $attr ) ) {
                    return new WP_Error( 'bad_attr', 'Attribute may not be removed.', array( 'status' => 400 ) );
                }
                // Optional: only remove while the attribute still holds the value
                // that was reported, so a later correct value is left alone.
                if ( isset( $in['value'] ) && '' !== (string) $in['value'] ) {
                    $rule['value'] = substr( wp_strip_all_tags( (string) $in['value'] ), 0, 300 );
                }
                $rule['match'] = $match;
                $rule['attr']  = $attr;
                $rule['id']      = 'r_' . wp_generate_password( 12, false, false );
                $rule['enabled'] = true;
                $rule['created'] = gmdate( 'c' );
                return $rule;
            }
            if ( ! in_array( $attr, self::ATTRS, true ) ) {
                return new WP_Error( 'bad_attr', 'Attribute not allowed.', array( 'status' => 400 ) );
            }
            $value = isset( $in['value'] ) ? (string) $in['value'] : '';
            $value = wp_strip_all_tags( $value );
            if ( strlen( $value ) > 300 ) {
                return new WP_Error( 'bad_value', 'Value too long.', array( 'status' => 400 ) );
            }
            if ( 'tabindex' === $attr && ! preg_match( '/^-?\d{1,2}$/', $value ) ) {
                return new WP_Error( 'bad_value', 'tabindex must be a small integer.', array( 'status' => 400 ) );
            }
            if ( 'lang' === $attr && ! preg_match( '/^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$/', $value ) ) {
                return new WP_Error( 'bad_value', 'lang must be a BCP 47 tag.', array( 'status' => 400 ) );
            }
            $rule['match'] = $match;
            $rule['attr']  = $attr;
            $rule['value'] = $value;
        } elseif ( 'css' === $op ) {
            $css = isset( $in['css'] ) ? (string) $in['css'] : '';
            $clean = self::validate_css( $css );
            if ( is_wp_error( $clean ) ) {
                return $clean;
            }
            $rule['css'] = $clean;
        } elseif ( 'fix_viewport' === $op ) {
            $rule['note'] = 'Let visitors zoom: remove user-scalable=no and a low maximum-scale from the viewport tag';
        } elseif ( 'ensure_title' === $op ) {
            $text = isset( $in['text'] ) ? trim( substr( wp_strip_all_tags( (string) $in['text'] ), 0, 120 ) ) : '';
            if ( '' === $text ) {
                return new WP_Error( 'bad_value', 'A title is required.', array( 'status' => 400 ) );
            }
            $rule['text'] = $text;
        } elseif ( 'hide_hollow_links' === $op ) {
            // Takes no parameters: what it may touch is fixed in apply_hide_hollow_links().
            $rule['note'] = 'Hide links with no content from assistive technology';
        } elseif ( 'name_from_text' === $op ) {
            $rule['note'] = 'Put a link\'s own text back into a label that held only "(opens in a new tab)"';
        } elseif ( 'label_to_control' === $op ) {
            $rule['note'] = 'Move a label element\'s aria-label to the form control it labels';
        } else {
            $rule['text'] = isset( $in['text'] ) ? substr( wp_strip_all_tags( (string) $in['text'] ), 0, 60 ) : 'Skip to content';
        }
        $rule['id']      = 'r_' . wp_generate_password( 12, false, false );
        $rule['enabled'] = true;
        $rule['created'] = gmdate( 'c' );
        return $rule;
    }

    /** One or more `selector { prop: value; … }` blocks; whitelisted props, safe values only. */
    public static function validate_css( $css ) {
        if ( strlen( $css ) > 4000 ) {
            return new WP_Error( 'bad_css', 'CSS too long.', array( 'status' => 400 ) );
        }
        if ( ! preg_match_all( '/([^{}]{1,300})\{([^{}]{1,1000})\}/', $css, $blocks, PREG_SET_ORDER ) ) {
            return new WP_Error( 'bad_css', 'No CSS rule found.', array( 'status' => 400 ) );
        }
        $out = array();
        foreach ( $blocks as $b ) {
            $sel = trim( $b[1] );
            // Quotes and the child combinator are ordinary CSS (axe reports
            // selectors like a[href$="x.com"] and .wrap > a) and cannot escape a
            // <style> element. What can: "<" (for </style>), backslash escapes,
            // and comments that would swallow the rules after this one.
            if ( '' === $sel || preg_match( '/[<\\\\]|\/\*|\*\/|@|url\(|expression|javascript/i', $sel ) ) {
                return new WP_Error( 'bad_css', 'Selector not allowed.', array( 'status' => 400 ) );
            }
            $decls = array();
            foreach ( explode( ';', $b[2] ) as $d ) {
                $d = trim( $d );
                if ( '' === $d ) {
                    continue;
                }
                // A site colour setting (CSS custom property), e.g. Elementor's
                // --e-global-color-text. One value corrects every element that
                // uses it without overriding elements that set their own colour.
                // The name is kept exactly as given (custom property names are
                // case-sensitive); the value must be a plain hex colour.
                if ( preg_match( '/^(--[A-Za-z0-9][A-Za-z0-9_-]{0,80})\s*:\s*(#[0-9a-fA-F]{3,8})\s*(!important)?$/', $d, $cm ) ) {
                    $decls[] = $cm[1] . ': ' . strtolower( $cm[2] ) . ' !important';
                    continue;
                }
                // Hiding is allowed for one thing only: elements with nothing in
                // them (an empty link left behind in page content, which a
                // screen reader announces as an unnamed link). Every selector in
                // the block must carry :empty, so no content can be hidden.
                if ( preg_match( '/^display\s*:\s*none\s*(!important)?$/i', $d ) ) {
                    foreach ( explode( ',', $sel ) as $part ) {
                        if ( false === strpos( $part, ':empty' ) ) {
                            return new WP_Error( 'bad_css', 'display: none is only allowed on :empty elements.', array( 'status' => 400 ) );
                        }
                    }
                    $decls[] = 'display: none !important';
                    continue;
                }
                if ( ! preg_match( '/^([a-z-]+)\s*:\s*([#\w\s().,%\/-]+?)\s*(!important)?$/i', $d, $m ) ) {
                    return new WP_Error( 'bad_css', 'Declaration not allowed: ' . substr( $d, 0, 60 ), array( 'status' => 400 ) );
                }
                $prop = strtolower( $m[1] );
                if ( ! in_array( $prop, self::CSS_PROPS, true ) ) {
                    return new WP_Error( 'bad_css', 'Property not allowed: ' . $prop, array( 'status' => 400 ) );
                }
                $decls[] = $prop . ': ' . trim( $m[2] ) . ' !important';
            }
            if ( ! $decls ) {
                return new WP_Error( 'bad_css', 'Empty rule.', array( 'status' => 400 ) );
            }
            $out[] = $sel . ' { ' . implode( '; ', $decls ) . '; }';
        }
        return implode( "\n", $out );
    }

    // ---- Apply to a captured document ------------------------------------

    public static function apply( $html ) {
        $rules = self::rules();
        if ( ! $rules || ! is_string( $html ) || '' === $html ) {
            return $html;
        }
        $css = array();
        foreach ( $rules as $r ) {
            if ( empty( $r['enabled'] ) ) {
                continue;
            }
            try {
                if ( 'set_attr' === $r['op'] ) {
                    $html = self::apply_set_attr( $html, $r );
                } elseif ( 'remove_attr' === $r['op'] ) {
                    $html = self::apply_remove_attr( $html, $r );
                } elseif ( 'fix_viewport' === $r['op'] ) {
                    $html = self::apply_fix_viewport( $html );
                } elseif ( 'ensure_title' === $r['op'] ) {
                    $html = self::apply_ensure_title( $html, $r );
                } elseif ( 'css' === $r['op'] ) {
                    $css[] = '/* ' . $r['id'] . ' */ ' . $r['css'];
                } elseif ( 'skip_link' === $r['op'] ) {
                    $html = self::apply_skip_link( $html, $r );
                } elseif ( 'hide_hollow_links' === $r['op'] ) {
                    $html = self::apply_hide_hollow_links( $html );
                } elseif ( 'name_from_text' === $r['op'] ) {
                    $html = self::apply_name_from_text( $html );
                } elseif ( 'label_to_control' === $r['op'] ) {
                    $html = self::apply_label_to_control( $html );
                }
            } catch ( Throwable $e ) {
                // A rule must never break the page.
                continue;
            }
        }
        if ( $css ) {
            $block = "\n<style id=\"pgcc-a11y-rules\">\n" . implode( "\n", $css ) . "\n</style>\n";
            $html  = preg_replace( '/<\/head>/i', $block . '</head>', $html, 1 ) ?: $html;
        }
        return $html;
    }

    private static function attr_of( $tag, $name ) {
        if ( preg_match( '/\s' . preg_quote( $name, '/' ) . '\s*=\s*("([^"]*)"|\'([^\']*)\'|([^\s>]+))/i', $tag, $m ) ) {
            if ( isset( $m[2] ) && '' !== $m[2] ) { return $m[2]; }
            if ( isset( $m[3] ) && '' !== $m[3] ) { return $m[3]; }
            if ( isset( $m[4] ) ) { return $m[4]; }
            return '';
        }
        return null;
    }

    private static function file_key( $src ) {
        $p = wp_parse_url( $src, PHP_URL_PATH );
        $b = $p ? basename( $p ) : (string) $src;
        return strtolower( preg_replace( '/-\d+x\d+(?=\.[a-z0-9]+$)/i', '', $b ) );
    }

    private static function matches( $open_tag, array $m ) {
        if ( isset( $m['id'] ) && self::attr_of( $open_tag, 'id' ) !== $m['id'] ) {
            return false;
        }
        if ( isset( $m['name'] ) && self::attr_of( $open_tag, 'name' ) !== $m['name'] ) {
            return false;
        }
        if ( isset( $m['href'] ) ) {
            $h = self::attr_of( $open_tag, 'href' );
            if ( null === $h || untrailingslashit( $h ) !== untrailingslashit( $m['href'] ) ) {
                return false;
            }
        }
        if ( isset( $m['src'] ) ) {
            $s = self::attr_of( $open_tag, 'src' );
            if ( null === $s || self::file_key( $s ) !== self::file_key( $m['src'] ) ) {
                return false;
            }
        }
        if ( isset( $m['class'] ) ) {
            $c = self::attr_of( $open_tag, 'class' );
            $have = $c ? preg_split( '/\s+/', trim( $c ) ) : array();
            foreach ( $m['class'] as $t ) {
                if ( ! in_array( $t, $have, true ) ) {
                    return false;
                }
            }
        }
        return true;
    }

    private static function set_attr( $open_tag, $attr, $value ) {
        $esc = esc_attr( $value );
        if ( preg_match( '/\s' . preg_quote( $attr, '/' ) . '\s*=\s*("[^"]*"|\'[^\']*\'|[^\s>]+)/i', $open_tag ) ) {
            // Only fill EMPTY/missing names — never overwrite text a human wrote
            // (an existing non-empty alt/aria-label is their call), except lang/tabindex/role.
            $cur = self::attr_of( $open_tag, $attr );
            if ( '' !== $cur && ! in_array( $attr, array( 'lang', 'tabindex', 'role', 'aria-hidden' ), true ) ) {
                return $open_tag;
            }
            return preg_replace( '/\s' . preg_quote( $attr, '/' ) . '\s*=\s*("[^"]*"|\'[^\']*\'|[^\s>]+)/i', ' ' . $attr . '="' . $esc . '"', $open_tag, 1 );
        }
        return preg_replace( '/^<([a-z0-9]+)/i', '<$1 ' . $attr . '="' . $esc . '"', $open_tag, 1 );
    }

    private static function apply_set_attr( $html, array $r ) {
        $tag   = $r['match']['tag'];
        $count = 0;
        return preg_replace_callback( '/<' . preg_quote( $tag, '/' ) . '\b[^>]*>/i', function ( $m ) use ( $r, &$count ) {
            if ( $count >= 50 || ! PGCC_A11y_Rules::matches_public( $m[0], $r['match'] ) ) {
                return $m[0];
            }
            $count++;
            return PGCC_A11y_Rules::set_attr_public( $m[0], $r['attr'], $r['value'] );
        }, $html );
    }

    public static function matches_public( $t, $m ) { return self::matches( $t, $m ); }

    /** May this attribute be removed by a remove_attr rule? */
    public static function removable( $attr ) {
        return in_array( $attr, self::REMOVABLE, true ) || 1 === preg_match( '/^aria-[a-z]{2,30}$/', (string) $attr );
    }

    /**
     * Take one attribute off the elements a rule matches. For attributes that are
     * wrong for the element (an ARIA attribute its role does not support, a role
     * that does not exist, an autocomplete value browsers ignore): assistive
     * technology already ignores or mis-reads them, so removing them changes
     * nothing a visitor sees. When the rule carries a value, the attribute is
     * removed only while it still holds that value.
     */
    private static function apply_remove_attr( $html, array $r ) {
        $tag   = $r['match']['tag'];
        $attr  = $r['attr'];
        if ( ! self::removable( $attr ) ) {
            return $html;
        }
        $count = 0;
        $re    = '/\s' . preg_quote( $attr, '/' ) . '(\s*=\s*("[^"]*"|\'[^\']*\'|[^\s>]+))?(?=[\s>\/])/i';
        return preg_replace_callback( '/<' . preg_quote( $tag, '/' ) . '\b[^>]*>/i', function ( $m ) use ( $r, $attr, $re, &$count ) {
            if ( $count >= 50 || ! PGCC_A11y_Rules::matches_public( $m[0], $r['match'] ) ) {
                return $m[0];
            }
            if ( isset( $r['value'] ) ) {
                $cur = PGCC_A11y_Rules::attr_of_public( $m[0], $attr );
                if ( null === $cur || html_entity_decode( $cur, ENT_QUOTES ) !== $r['value'] ) {
                    return $m[0];
                }
            }
            $out = preg_replace( $re, '', $m[0], 1 );
            if ( null === $out || $out === $m[0] ) {
                return $m[0];
            }
            $count++;
            return $out;
        }, $html );
    }

    public static function attr_of_public( $t, $n ) { return self::attr_of( $t, $n ); }

    /**
     * A viewport tag that stops visitors zooming (user-scalable=no, or a
     * maximum-scale below 5). Only those two settings are taken out; width and
     * initial-scale stay as the theme set them.
     */
    private static function apply_fix_viewport( $html ) {
        return preg_replace_callback( '/<meta\b[^>]*\bname\s*=\s*["\']?viewport["\']?[^>]*>/i', function ( $m ) {
            $content = PGCC_A11y_Rules::attr_of_public( $m[0], 'content' );
            if ( null === $content || '' === $content ) {
                return $m[0];
            }
            $keep = array();
            foreach ( preg_split( '/[,;]/', $content ) as $part ) {
                $part = trim( $part );
                if ( '' === $part ) {
                    continue;
                }
                if ( preg_match( '/^user-scalable\s*=\s*(no|0|false)$/i', $part ) ) {
                    continue;
                }
                if ( preg_match( '/^maximum-scale\s*=\s*([0-9.]+)$/i', $part, $mm ) && (float) $mm[1] < 5 ) {
                    continue;
                }
                $keep[] = $part;
            }
            $new = implode( ', ', $keep );
            if ( $new === $content || '' === $new ) {
                return $m[0];
            }
            return preg_replace( '/(\scontent\s*=\s*)("[^"]*"|\'[^\']*\')/i', '${1}"' . esc_attr( $new ) . '"', $m[0], 1 );
        }, $html, 1 );
    }

    /** A page with no title, or an empty one, gets the given text. A title that has text is never touched. */
    private static function apply_ensure_title( $html, array $r ) {
        $title = '<title>' . esc_html( $r['text'] ) . '</title>';
        if ( preg_match( '/<head\b[^>]*>.*?<\/head>/is', $html, $head ) ) {
            if ( preg_match( '/<title\b[^>]*>(.*?)<\/title>/is', $head[0], $t ) ) {
                if ( '' !== trim( wp_strip_all_tags( $t[1] ) ) ) {
                    return $html;
                }
                $pos = strpos( $html, $t[0] );
                return false === $pos ? $html : substr_replace( $html, $title, $pos, strlen( $t[0] ) );
            }
            $end = stripos( $html, '</head>' );
            return false === $end ? $html : substr_replace( $html, $title . "\n", $end, 0 );
        }
        return $html;
    }
    public static function set_attr_public( $t, $a, $v ) { return self::set_attr( $t, $a, $v ); }

    /**
     * A link with nothing in it -- <a href="..."></a>, or one wrapping only empty
     * formatting tags such as <a href="..."><b></b></a> -- shows nothing on the
     * page, but a screen reader still stops on it and announces an unnamed link.
     * They are leftovers from editing. Mark each as hidden from assistive
     * technology and take it out of the tab order. Nothing is removed and nothing
     * visible changes.
     *
     * Deliberately narrow. Touched only when the link has an href and NONE of:
     * id, class, name, role, style, title, tabindex, any aria-* or data-*
     * attribute (those can mean it is styled as an icon, or is a script target);
     * and its content is only whitespace and attribute-less b/strong/i/em/span/
     * u/small/font tags that are themselves empty. An <i class="icon"> inside
     * the link has an attribute, so an icon link is never matched.
     */
    /**
     * Classes an editor adds to links it has touched and that carry no styling
     * of their own. A hollow link wearing only these is still a hollow link.
     */
    const EDITOR_LINK_CLASSES = array( 'ek-link' );

    /** The attribute string with a class attribute removed when it holds only editor classes. */
    private static function without_editor_class( $attrs ) {
        return preg_replace_callback( '/\\sclass\\s*=\\s*("([^"]*)"|\'([^\']*)\')/i', function ( $m ) {
            $val    = isset( $m[3] ) && '' !== $m[3] ? $m[3] : ( isset( $m[2] ) ? $m[2] : '' );
            $tokens = preg_split( '/\\s+/', trim( $val ), -1, PREG_SPLIT_NO_EMPTY );
            foreach ( $tokens as $t ) {
                if ( ! in_array( $t, self::EDITOR_LINK_CLASSES, true ) ) {
                    return $m[0];
                }
            }
            return '';
        }, $attrs );
    }

    /**
     * A link whose label was set to nothing but "(opens in a new tab)". The
     * label replaces the link's text for screen readers, so "Generation Z" is
     * announced as "opens in a new tab". Put the link's own text back in front:
     * aria-label="Generation Z (opens in a new tab)". Only when the label is
     * exactly such a note and the link has text of its own; any other label is
     * someone's choice and is left alone.
     */
    private static function apply_name_from_text( $html ) {
        $out = preg_replace_callback(
            '#(<a\\b[^<>]*>)(.*?)</a>#is',
            function ( $m ) {
                $label = self::attr_of( $m[1], 'aria-label' );
                if ( null === $label ) {
                    return $m[0];
                }
                $note = trim( html_entity_decode( $label, ENT_QUOTES, 'UTF-8' ) );
                if ( ! preg_match( '/^\\(?\\s*opens in (a )?new (tab|window)\\s*\\)?$/i', $note ) ) {
                    return $m[0];
                }
                if ( false !== stripos( $m[2], '<a' ) ) {
                    return $m[0];
                }
                $text = trim( preg_replace( '/\\s+/', ' ', html_entity_decode( strip_tags( $m[2] ), ENT_QUOTES, 'UTF-8' ) ) );
                if ( '' === $text || strlen( $text ) > 200 ) {
                    return $m[0];
                }
                $value = htmlspecialchars( $text . ' ' . $note, ENT_QUOTES, 'UTF-8' );
                $open  = preg_replace_callback( '/\\saria-label\\s*=\\s*("[^"]*"|\'[^\']*\')/i', function () use ( $value ) {
                    return ' aria-label="' . $value . '"';
                }, $m[1], 1 );
                return ( null === $open ? $m[1] : $open ) . $m[2] . '</a>';
            },
            $html
        );
        return null === $out ? $html : $out;
    }

    /**
     * aria-label is not allowed on a <label> element, and a control whose only
     * label is hidden (a CSS-only menu toggle: a checkbox plus a "burger" label)
     * has no name. One fault, two reports. Move the text to the control the
     * label points at: <label for="X" aria-label="Open menu"> + <input id="X">
     * becomes <label for="X"> + <input id="X" aria-label="Open menu">. Only when
     * the label has no role, the control exists in the page, and the control has
     * no aria-label or aria-labelledby of its own.
     */
    private static function apply_label_to_control( $html ) {
        if ( ! preg_match_all( '#<label\\b[^<>]*>#i', $html, $labels ) ) {
            return $html;
        }
        foreach ( array_unique( $labels[0] ) as $tag ) {
            $for  = self::attr_of( $tag, 'for' );
            $text = self::attr_of( $tag, 'aria-label' );
            if ( null === $for || '' === $for || null === $text || '' === trim( $text ) || null !== self::attr_of( $tag, 'role' ) ) {
                continue;
            }
            if ( ! preg_match( '/^[A-Za-z][A-Za-z0-9_:.-]{0,80}$/', $for ) ) {
                continue;
            }
            $moved = false;
            $next  = preg_replace_callback(
                '#<(?:input|select|textarea|button)\\b[^<>]*>#i',
                function ( $c ) use ( $for, $text, &$moved ) {
                    if ( $moved || self::attr_of( $c[0], 'id' ) !== $for ) {
                        return $c[0];
                    }
                    if ( null !== self::attr_of( $c[0], 'aria-label' ) || null !== self::attr_of( $c[0], 'aria-labelledby' ) ) {
                        return $c[0];
                    }
                    $moved = true;
                    $safe = htmlspecialchars( html_entity_decode( $text, ENT_QUOTES, 'UTF-8' ), ENT_QUOTES, 'UTF-8' );
                    return preg_replace_callback( '/^<([a-z0-9]+)/i', function ( $t ) use ( $safe ) {
                        return '<' . $t[1] . ' aria-label="' . $safe . '"';
                    }, $c[0], 1 );
                },
                $html
            );
            if ( ! $moved || null === $next ) {
                continue;
            }
            $bare = preg_replace( '/\\saria-label\\s*=\\s*("[^"]*"|\'[^\']*\')/i', '', $tag, 1 );
            $html = str_replace( $tag, $bare, $next );
        }
        return $html;
    }

    private static function apply_hide_hollow_links( $html ) {
        $blank = '(?:\s|&nbsp;|&\#160;|&\#xa0;)';
        $out   = preg_replace_callback(
            '#<a\b([^<>]*)>((?:' . $blank . '|<(b|strong|i|em|span|u|small|font)>' . $blank . '*</\3>)*)</a>#i',
            function ( $m ) {
                $attrs = $m[1];
                if ( ! preg_match( '/\bhref\s*=/i', $attrs ) ) {
                    return $m[0];
                }
                if ( preg_match( '/\b(id|class|name|role|style|title|tabindex|aria-[a-z]+|data-[a-z0-9-]+)\s*=/i', self::without_editor_class( $attrs ) ) ) {
                    return $m[0];
                }
                return '<a' . $attrs . ' aria-hidden="true" tabindex="-1">' . $m[2] . '</a>';
            },
            $html
        );
        if ( null === $out ) {
            $out = $html;
        }

        // The same fault as it usually appears in the page source: a link opened
        // around another link, <a href="X"><b><a href="X">text</a></b></a>.
        // Links cannot nest, so the browser closes the outer one at once and
        // leaves an empty link in front of the real one (which is what a scan
        // reports). Drop the outer opening tag: the real link is untouched, and
        // the now-unmatched closing tag is ignored by every HTML parser. Same
        // narrow conditions as above for the tag that is dropped.
        $unwrapped = preg_replace_callback(
            '#<a\\b([^<>]*)>((?:\\s|<(?:b|strong|i|em|span|u|small|font)>)*)(?=<a\\b)#i',
            function ( $m ) {
                $attrs = $m[1];
                if ( ! preg_match( '/\\bhref\\s*=/i', $attrs ) ) {
                    return $m[0];
                }
                if ( preg_match( '/\\b(id|class|name|role|style|title|tabindex|aria-[a-z]+|data-[a-z0-9-]+)\\s*=/i', self::without_editor_class( $attrs ) ) ) {
                    return $m[0];
                }
                return $m[2];
            },
            $out
        );
        return null === $unwrapped ? $out : $unwrapped;
    }

    private static function apply_skip_link( $html, array $r ) {
        if ( stripos( $html, 'pgcc-skip-link' ) !== false ) {
            return $html;
        }
        // Target: <main id=…>, else give <main> an id, else #content.
        $target = null;
        if ( preg_match( '/<main\b[^>]*>/i', $html, $mm ) ) {
            $id = self::attr_of( $mm[0], 'id' );
            if ( $id ) {
                $target = $id;
            } else {
                $html   = preg_replace( '/<main\b/i', '<main id="pgcc-main"', $html, 1 );
                $target = 'pgcc-main';
            }
        } elseif ( preg_match( '/\sid\s*=\s*"(content|main|primary)"/i', $html, $im ) ) {
            $target = $im[1];
        }
        if ( ! $target ) {
            return $html;
        }
        $text = isset( $r['text'] ) ? $r['text'] : 'Skip to content';
        $link = '<a class="pgcc-skip-link" href="#' . esc_attr( $target ) . '">' . esc_html( $text ) . '</a>';
        $css  = '<style id="pgcc-skip-link-css">.pgcc-skip-link{position:absolute;left:-9999px;top:8px;z-index:100000;background:#111;color:#fff;padding:8px 16px;border-radius:4px;text-decoration:none}.pgcc-skip-link:focus{left:8px;outline:3px solid #2563eb}</style>';
        $html = preg_replace( '/<\/head>/i', $css . '</head>', $html, 1 ) ?: $html;
        return preg_replace( '/(<body\b[^>]*>)/i', '$1' . $link, $html, 1 ) ?: $html;
    }
}

// ---- Hook into the existing output buffer ------------------------------------

add_filter( 'pgcc_rewritten_html', array( 'PGCC_A11y_Rules', 'apply' ), 20 );

// ---- REST -------------------------------------------------------------------

add_action( 'rest_api_init', 'pgcc_a11y_register_rules_endpoints' );
function pgcc_a11y_register_rules_endpoints() {
    $perm = function () { return current_user_can( 'manage_options' ); };
    register_rest_route( 'pgcc/v1', '/a11y/rules', array(
        array( 'methods' => 'GET', 'callback' => 'pgcc_a11y_rules_list', 'permission_callback' => $perm ),
        array( 'methods' => 'POST', 'callback' => 'pgcc_a11y_rules_add', 'permission_callback' => $perm ),
    ) );
    register_rest_route( 'pgcc/v1', '/a11y/rules/(?P<id>r_[A-Za-z0-9]+)', array(
        'methods'             => 'DELETE',
        'callback'            => 'pgcc_a11y_rules_delete',
        'permission_callback' => $perm,
    ) );
}

function pgcc_a11y_rules_list() {
    return rest_ensure_response( array( 'success' => true, 'rules' => PGCC_A11y_Rules::rules() ) );
}

function pgcc_a11y_rules_add( WP_REST_Request $req ) {
    $rules = PGCC_A11y_Rules::rules();
    $rule  = PGCC_A11y_Rules::validate( (array) $req->get_json_params() );
    if ( is_wp_error( $rule ) ) {
        return $rule;
    }
    // One of each of these is all a site can use: answer with the one already there.
    if ( in_array( $rule['op'], array( 'hide_hollow_links', 'name_from_text', 'label_to_control', 'fix_viewport', 'ensure_title' ), true ) ) {
        foreach ( $rules as $existing ) {
            if ( isset( $existing['op'] ) && $rule['op'] === $existing['op'] ) {
                return rest_ensure_response( array( 'success' => true, 'ruleId' => $existing['id'] ) );
            }
        }
    }
    $css_count = 0;
    $css_bytes = 0;
    foreach ( $rules as $existing ) {
        if ( isset( $existing['op'] ) && 'css' === $existing['op'] ) {
            $css_count++;
            $css_bytes += strlen( isset( $existing['css'] ) ? (string) $existing['css'] : '' );
        }
    }
    if ( 'css' === $rule['op'] ) {
        $over = $css_count >= PGCC_A11y_Rules::MAX_CSS
            || ( $css_bytes + strlen( (string) $rule['css'] ) ) > PGCC_A11y_Rules::MAX_CSS_BYTES;
    } else {
        $over = ( count( $rules ) - $css_count ) >= PGCC_A11y_Rules::MAX;
    }
    if ( $over ) {
        return new WP_Error( 'too_many', 'Rule limit reached.', array( 'status' => 409 ) );
    }
    $rules[] = $rule;
    update_option( PGCC_A11y_Rules::OPTION, $rules, false );
    if ( function_exists( 'pgcc_purge_known_caches' ) ) {
        pgcc_purge_known_caches();
    }
    return rest_ensure_response( array( 'success' => true, 'ruleId' => $rule['id'] ) );
}

function pgcc_a11y_rules_delete( WP_REST_Request $req ) {
    $id    = (string) $req['id'];
    $rules = PGCC_A11y_Rules::rules();
    $kept  = array_values( array_filter( $rules, function ( $r ) use ( $id ) { return $r['id'] !== $id; } ) );
    update_option( PGCC_A11y_Rules::OPTION, $kept, false );
    if ( function_exists( 'pgcc_purge_known_caches' ) ) {
        pgcc_purge_known_caches();
    }
    return rest_ensure_response( array( 'success' => true, 'removed' => count( $rules ) - count( $kept ) ) );
}
