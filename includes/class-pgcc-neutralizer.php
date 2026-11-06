<?php
if ( ! defined( 'ABSPATH' ) ) {
	exit; // Exit if accessed directly.
}

/**
 * PGCC_Neutralizer — server-side neutralization of hardcoded external trackers
 * (Track A prior-restraint): external <script src> tags, INLINE <script> tracker
 * snippets, <img> tracking pixels, and consent-gated <iframe> embeds.
 *
 * This class is INTENTIONALLY free of every WordPress dependency: it defines a
 * class and nothing else (no `add_action`, no `get_option`, no side effects at
 * include time). That is what lets the PHPUnit-style test harness in
 * tests/test-neutralize.php include and exercise the REAL transform with real
 * HTML in -> HTML out, with no WordPress bootstrap. The WordPress-coupled glue
 * (reading options, output buffering, host reporting) lives in the main plugin
 * file and calls PGCC_Neutralizer::rewrite().
 *
 * WHY REGEX, NOT DOMDocument
 * --------------------------
 * The contract is "leave all other markup byte-identical." PHP's DOMDocument
 * (libxml) cannot honor that: it rewrites the doctype, injects <html>/<body>
 * wrappers, reorders/normalizes attributes, drops unknown/custom elements, and
 * chokes on the malformed HTML real sites ship. A full HTML5 parse + reserialize
 * would mutate bytes all over the page. Instead we surgically match ONLY the
 * opening tags we intend to change and return every other byte untouched.
 *
 * SAFETY BOUNDS (documented, not hand-waved):
 *   - The <script src> pass matches only a `<script ...>` OPENING tag that
 *     carries a `src` attribute. Inline `<script>...</script>` (no src) is
 *     handled by a SEPARATE pass (inline_rewrite) that matches the whole block
 *     and neutralizes it ONLY when its body carries a known tracker signature
 *     (INLINE_SIGNATURES); a first-party inline script is left byte-identical.
 *   - HTML comments and CDATA sections are MASKED before scanning and restored
 *     after, so a commented-out `<!-- <script src=tracker> -->` is never
 *     rewritten and the regex can never run across a comment boundary.
 *   - The opening-tag pattern is bounded by `[^>]` for the attribute run, so a
 *     pathological tag whose earlier attribute value contains a literal '>'
 *     inside quotes simply WON'T MATCH and is left verbatim. That is the
 *     fail-safe direction (not corrupted, just not neutralized server-side — the
 *     client stub remains the backstop for it).
 *   - `<scriptfoo` cannot match (we require `<script` followed by whitespace,
 *     '>' , or '/').
 *   - Idempotent: a tag we already neutralized carries data-apc-blocked-by and
 *     no longer has a `src=` attribute, so a second pass matches nothing and the
 *     output is byte-identical to the first pass.
 *
 * KNOWN-TRACKER LIST
 * ------------------
 * RULES / NECESSARY_BYPASS / GOOGLE_TAG_HOSTS below MIRROR the inline lists in
 * widget/src/stub.ts (INLINE_RULES, NECESSARY_BYPASS_HOSTS, GOOGLE_TAG_HOSTS).
 * They MUST be kept in sync with that file — it is the source of truth for which
 * hosts are trackers and what category each is. Matching semantics mirror the
 * stub's matchUrl(): host is a substring match (indexOf !== -1), the optional
 * path prefix is a startsWith on the URL path.
 */

if ( ! class_exists( 'PGCC_Neutralizer' ) ) :

class PGCC_Neutralizer {

	/**
	 * Tracker rules mirrored from widget/src/stub.ts INLINE_RULES.
	 * Each entry: array( host_substring, path_prefix_or_null, category ).
	 * Category is one of: analytics | marketing | functional.
	 */
	const RULES = array(
		// --- Analytics ---
		array( 'google-analytics.com', null, 'analytics' ),
		array( 'googletagmanager.com', null, 'analytics' ),
		array( 'analytics.google.com', null, 'analytics' ),
		array( 'plausible.io', null, 'analytics' ),
		array( 'cdn.segment.com', null, 'analytics' ),
		array( 'api.segment.io', null, 'analytics' ),
		array( 'cdn.mxpnl.com', null, 'analytics' ),
		array( 'api.mixpanel.com', null, 'analytics' ),
		array( 'cdn.amplitude.com', null, 'analytics' ),
		array( 'api.amplitude.com', null, 'analytics' ),
		array( 'static.hotjar.com', null, 'analytics' ),
		array( 'script.hotjar.com', null, 'analytics' ),
		array( 'js.hs-analytics.net', null, 'analytics' ),
		array( 'bat.bing.com', null, 'analytics' ),
		array( 'clarity.ms', null, 'analytics' ),
		array( 'static.cloudflareinsights.com', null, 'analytics' ),
		array( 'rum.hlx.page', null, 'analytics' ),
		array( 'stats.wp.com', null, 'analytics' ),
		array( 'js-agent.newrelic.com', null, 'analytics' ),
		array( 'bam.nr-data.net', null, 'analytics' ),
		array( 'browser.sentry-cdn.com', null, 'analytics' ),
		array( 'cdn.heapanalytics.com', null, 'analytics' ),
		array( 't.co', null, 'analytics' ),
		array( 'analytics.tiktok.com', null, 'analytics' ),
		array( 'cdn.mouseflow.com', null, 'analytics' ),
		array( 'widget.intercom.io', '/widget/', 'analytics' ),
		array( 'cdn.rudderlabs.com', null, 'analytics' ),
		array( 'matomo.', null, 'analytics' ),
		array( 'piwik.', null, 'analytics' ),
		array( 'js.driftt.com', null, 'analytics' ),
		array( 'snap.licdn.com', null, 'analytics' ),

		// --- Marketing / Advertising ---
		array( 'connect.facebook.net', null, 'marketing' ),
		array( 'www.facebook.com', '/tr', 'marketing' ),
		array( 'ads.linkedin.com', null, 'marketing' ),
		array( 'px.ads.linkedin.com', null, 'marketing' ),
		array( 'googleads.g.doubleclick.net', null, 'marketing' ),
		array( 'pagead2.googlesyndication.com', null, 'marketing' ),
		array( 'www.googleadservices.com', null, 'marketing' ),
		array( 'adservice.google.com', null, 'marketing' ),
		array( 'static.ads-twitter.com', null, 'marketing' ),
		array( 'cdn.taboola.com', null, 'marketing' ),
		array( 'cdn.outbrain.com', null, 'marketing' ),
		array( 's.pinimg.com', '/ct/', 'marketing' ),
		array( 'ct.pinterest.com', null, 'marketing' ),
		array( 'widgets.pinterest.com', null, 'marketing' ),
		array( 'js.hsforms.net', null, 'marketing' ),
		array( 'sc-static.net', null, 'marketing' ),
		array( 'tr.snapchat.com', null, 'marketing' ),
		array( 'cdn.shopify.com', '/s/trekkie', 'marketing' ),
		array( 'www.redditstatic.com', '/ads/', 'marketing' ),
		array( 'pixel.reddit.com', null, 'marketing' ),
		array( 'd.turn.com', null, 'marketing' ),
		array( 'ib.adnxs.com', null, 'marketing' ),
		array( 'secure.adnxs.com', null, 'marketing' ),
		array( 'ad.doubleclick.net', null, 'marketing' ),
		array( 'cm.g.doubleclick.net', null, 'marketing' ),
		array( 'cdn.krxd.net', null, 'marketing' ),
		array( 'cdn.branch.io', null, 'marketing' ),
		array( 'app.link', null, 'marketing' ),
		array( 'tags.tiqcdn.com', null, 'marketing' ),
		array( 'assets.adobedtm.com', null, 'marketing' ),
		array( 'dpm.demdex.net', null, 'marketing' ),
		array( 'js.adsrvr.org', null, 'marketing' ),
		array( 'cdn.cookielaw.org', null, 'marketing' ),
		array( 'pixel.adsafeprotected.com', null, 'marketing' ),
		array( 'js.hubspot.com', '/analytics', 'marketing' ),
		array( 'munchkin.marketo.net', null, 'marketing' ),
		array( 'bat.r.msn.com', null, 'marketing' ),
		array( 'c.bing.com', null, 'marketing' ),
		array( 'www.clarity.ms', null, 'marketing' ),
		array( 'cdn.onesignal.com', null, 'marketing' ),
		array( 'px.spiceworks.com', null, 'marketing' ),
		array( 'js.zi-scripts.com', null, 'marketing' ),
		array( 's.yimg.com', '/wi/', 'marketing' ),
		array( 'pixel.wp.com', null, 'marketing' ),
		array( 'cdn.optimizely.com', null, 'marketing' ),
		array( 'cdn-3.convertexperiments.com', null, 'marketing' ),
		array( 'fast.wistia.com', null, 'marketing' ),
		array( 'tag.demandbase.com', null, 'marketing' ),
		array( 'cdn.bizible.com', null, 'marketing' ),
		array( 'cdn.pardot.com', null, 'marketing' ),
		array( 'pi.pardot.com', null, 'marketing' ),
		array( 'tracking.leadlander.com', null, 'marketing' ),
		array( 'metrics.api.drift.com', null, 'marketing' ),
		array( 'sjs.bizographics.com', null, 'marketing' ),
		array( 'cdn.callrail.com', null, 'marketing' ),

		// --- Functional (third-party widgets that track) ---
		array( 'apis.google.com', '/js/platform', 'functional' ),
		array( 'platform.twitter.com', null, 'functional' ),
		array( 'platform.linkedin.com', null, 'functional' ),
		array( 'www.youtube.com', '/iframe_api', 'functional' ),
		array( 'player.vimeo.com', null, 'functional' ),
		array( 'challenges.cloudflare.com', null, 'functional' ), // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- a host to recognise in the page, nothing is loaded from here.
	);

	/**
	 * Strictly-necessary cart/checkout/payment hosts — NEVER neutralized and
	 * NEVER captured as "unknown". Mirrors stub.ts NECESSARY_BYPASS_HOSTS.
	 * Matched as exact host or subdomain suffix (not substring).
	 */
	const NECESSARY_BYPASS = array(
		'stripe.com',
		'stripe.network',
		'paypal.com',
		'paypalobjects.com',
		'squareup.com',
		'squarecdn.com',
		'checkout.shopify.com',
		'shop.app',
		'checkout.bigcommerce.com',
	);

	/**
	 * Google tag hosts governed by Consent Mode. Mirrors stub.ts
	 * GOOGLE_TAG_HOSTS. When the operator runs Google Consent Mode, these are
	 * EXEMPTED from hard-blocking (Consent Mode governs them); otherwise they
	 * fall through to the analytics RULES above and are neutralized like any
	 * other tracker.
	 */
	const GOOGLE_TAG_HOSTS = array(
		'google-analytics.com',
		'googletagmanager.com',
		'analytics.google.com',
		'www.googletagmanager.com',
	);

	/**
	 * Curated high-precision tokens identifying a known tracker's INLINE
	 * bootstrap code (no src to match). MIRRORS INLINE_SIGNATURES in
	 * packages/shared/src/tracker-rules.ts — keep the two in sync. Each entry:
	 * array( signature_substring, category, is_google_tag ). is_google_tag marks
	 * tokens governed by Google Consent Mode (exempted when GCM is on).
	 *
	 * PRECISION OVER RECALL: an inline body has only its own text, so every token
	 * here is characteristic of a tracker's loader/init and is extremely unlikely
	 * to appear in unrelated first-party JS. Do NOT add broad tokens.
	 */
	const INLINE_SIGNATURES = array(
		// --- Google (Consent-Mode governed) ---
		array( 'googletagmanager.com/gtm.js', 'analytics', true ),
		array( 'googletagmanager.com/gtag/js', 'analytics', true ),
		array( 'google-analytics.com/analytics.js', 'analytics', true ),
		array( 'google-analytics.com/ga.js', 'analytics', true ),
		array( "ga('create'", 'analytics', true ),
		array( 'ga("create"', 'analytics', true ),
		array( "gtag('config'", 'analytics', true ),
		array( 'gtag("config"', 'analytics', true ),
		array( "gtag('js'", 'analytics', true ),
		array( 'gtag("js"', 'analytics', true ),
		// --- Marketing / Advertising (hard-blocked regardless of GCM) ---
		array( 'connect.facebook.net', 'marketing', false ),
		array( "fbq('init'", 'marketing', false ),
		array( 'fbq("init"', 'marketing', false ),
		array( 'static.ads-twitter.com', 'marketing', false ),
		array( "twq('config'", 'marketing', false ),
		array( "twq('init'", 'marketing', false ),
		array( 'snap.licdn.com', 'marketing', false ),
		array( '_linkedin_partner_id', 'marketing', false ),
		array( 'sc-static.net', 'marketing', false ),
		array( "snaptr('init'", 'marketing', false ),
		array( 'analytics.tiktok.com', 'marketing', false ),
		array( 'ttq.load(', 'marketing', false ),
		array( 's.pinimg.com', 'marketing', false ),
		array( "pintrk('load'", 'marketing', false ),
		array( 'redditstatic.com/ads', 'marketing', false ),
		array( "rdt('init'", 'marketing', false ),
		array( 'bat.bing.com', 'marketing', false ),
		array( 'js.hs-scripts.com', 'marketing', false ),
		// --- Analytics (hard-blocked regardless of GCM) ---
		array( 'cdn.mxpnl.com', 'analytics', false ),
		array( 'mixpanel.init(', 'analytics', false ),
		array( 'cdn.amplitude.com', 'analytics', false ),
		array( 'amplitude.getInstance(', 'analytics', false ),
		array( 'clarity.ms/tag', 'analytics', false ),
		array( 'static.hotjar.com', 'analytics', false ),
		array( '_hjSettings', 'analytics', false ),
		array( 'js.hs-analytics.net', 'analytics', false ),
		array( 'cdn.segment.com', 'analytics', false ),
	);

	/**
	 * Consent-gated third-party embed <iframe> hosts (YouTube, Vimeo, Google Maps,
	 * Spotify, social embeds). MIRRORS IFRAME_RULES in the widget stub
	 * (widget/src/stub.ts) and packages/shared/src/tracker-rules.ts. Each entry:
	 * array( host_substring, path_prefix_or_null, category ). A blocked iframe is
	 * a VISIBLE region, so it is neutralized to src="about:blank" (not removed)
	 * and the widget stub renders an "allow and load" placeholder over it.
	 */
	const IFRAME_RULES = array(
		// Functional embeds
		array( 'youtube.com', null, 'functional' ),
		array( 'youtube-nocookie.com', null, 'functional' ),
		array( 'maps.googleapis.com', null, 'functional' ),
		array( 'google.com', '/maps', 'functional' ),
		array( 'player.vimeo.com', null, 'functional' ),
		array( 'open.spotify.com', null, 'functional' ),
		// Marketing / social embeds
		array( 'facebook.com', null, 'marketing' ),
		array( 'instagram.com', null, 'marketing' ),
		array( 'twitter.com', null, 'marketing' ),
		array( 'x.com', null, 'marketing' ),
		array( 'platform.twitter.com', null, 'marketing' ),
	);

	/**
	 * Rewrite a full HTML document, neutralizing known external tracker
	 * <script src> tags and collecting hosts of unknown external scripts.
	 *
	 * @param string $html Full document HTML.
	 * @param array  $cfg  array(
	 *                       'site_host'   => string (the first-party host),
	 *                       'self_hosts'  => string[] (APC stub/core hosts to exempt),
	 *                       'gcm_enabled' => bool (exempt Google tag hosts),
	 *                     )
	 * @return array array( 'html' => string, 'unknown' => string[] (deduped hosts) )
	 */
	public static function rewrite( $html, array $cfg ) {
		$result = array( 'html' => $html, 'unknown' => array() );

		// Fast bail — nothing to do if there is neither a <script> nor an <img>
		// (the two tag families this neutralizer rewrites).
		if ( ! is_string( $html )
			|| ( stripos( $html, '<script' ) === false
				&& stripos( $html, '<img' ) === false
				&& stripos( $html, '<iframe' ) === false ) ) {
			return $result;
		}

		$site_host  = isset( $cfg['site_host'] ) ? strtolower( (string) $cfg['site_host'] ) : '';
		$self_hosts = array();
		if ( ! empty( $cfg['self_hosts'] ) && is_array( $cfg['self_hosts'] ) ) {
			foreach ( $cfg['self_hosts'] as $h ) {
				$h = strtolower( trim( (string) $h ) );
				if ( $h !== '' ) {
					$self_hosts[ $h ] = true;
				}
			}
		}
		$gcm_enabled = ! empty( $cfg['gcm_enabled'] );

		// 1. Mask comments + CDATA so commented-out tags are never touched and
		//    the script regex can never straddle a comment boundary.
		$masks  = array();
		$masked = self::mask_regions( $html, $masks );

		$unknown = array();

		// 2. Inline (no-src) tracker neutralization. The <script src> pass below
		//    only touches opening tags that carry a src, so a hardcoded inline
		//    gtag()/ga()/fbq()/GTM snippet — which executes on parse before any
		//    client stub can act — is neutralized here first. Mirrors the shared
		//    neutralizeInlineScripts() the edge Worker consumes.
		$masked = self::inline_rewrite( $masked, $gcm_enabled );

		// 3. Surgically rewrite ONLY opening <script ...> tags carrying a src.
		//    Pattern groups:
		//      1 = attribute text BEFORE src
		//      2 = the src value WITHOUT quotes (double-quoted alt)
		//      3 = the src value WITHOUT quotes (single-quoted alt)
		//      4 = attribute text AFTER src
		//    The leading (?=[\s/>]) guards against `<scriptfoo`.
		$pattern = '#<script(?=[\s/>])([^>]*?)\ssrc\s*=\s*(?:"([^"]*)"|\'([^\']*)\')([^>]*)>#i';

		$rewritten = preg_replace_callback(
			$pattern,
			function ( $m ) use ( $site_host, $self_hosts, $gcm_enabled, &$unknown ) {
				$full = $m[0];

				// Idempotency: a tag we already processed is left verbatim.
				if ( stripos( $full, 'data-apc-blocked-by' ) !== false
					|| stripos( $full, 'text/apc-blocked' ) !== false ) {
					return $full;
				}

				$pre  = $m[1];
				$src  = ( isset( $m[2] ) && $m[2] !== '' ) ? $m[2] : ( isset( $m[3] ) ? $m[3] : '' );
				$post = isset( $m[4] ) ? $m[4] : '';

				// Self-exemption: APC's own stub/core tag (carries data-apc-key
				// or data-apc-core). NEVER neutralize it.
				if ( stripos( $full, 'data-apc-key' ) !== false
					|| stripos( $full, 'data-apc-core' ) !== false ) {
					return $full;
				}

				$host = self::host_of( $src, $site_host );

				// No host (relative/same-origin), or explicitly same-origin: skip.
				if ( $host === '' || $host === $site_host ) {
					return $full;
				}
				// Self host (APC CDN): skip.
				if ( isset( $self_hosts[ $host ] ) ) {
					return $full;
				}
				// Strictly-necessary payment/checkout: never blockable, never
				// captured. Mirrors stub fail-safe.
				if ( self::is_bypass_host( $host ) ) {
					return $full;
				}
				// Google tag hosts under Consent Mode: exempt (Consent Mode
				// governs them). Without GCM they fall through to RULES.
				if ( $gcm_enabled && self::is_google_tag_host( $host ) ) {
					return $full;
				}

				$cat = self::match_category( $host, self::path_of( $src ) );

				if ( $cat === null ) {
					// Unknown external script: LEAVE IN PLACE, capture host.
					$unknown[ $host ] = true;
					return $full;
				}

				// Known tracker — neutralize. Build an inert tag that the client
				// stub's __apc_unblock_premarked() already knows how to revive:
				//   type="text/apc-blocked" + data-apc-src + data-apc-cat.
				$attrs = self::strip_type_attr( $pre . $post );
				$attrs = trim( $attrs );

				$safe_src = htmlspecialchars(
					html_entity_decode( $src, ENT_QUOTES, 'UTF-8' ),
					ENT_QUOTES,
					'UTF-8'
				);

				$rebuilt = '<script';
				if ( $attrs !== '' ) {
					$rebuilt .= ' ' . $attrs;
				}
				$rebuilt .= ' type="text/apc-blocked"';
				$rebuilt .= ' data-apc-src="' . $safe_src . '"';
				$rebuilt .= ' data-apc-cat="' . $cat . '"';
				$rebuilt .= ' data-apc-blocked-by="server"';
				$rebuilt .= '>';

				return $rebuilt;
			},
			$masked
		);

		// preg_replace_callback returns null on PCRE failure (e.g. backtrack
		// limit on a pathological page). Fail safe: keep the ORIGINAL html
		// rather than emitting a corrupted/empty document.
		if ( $rewritten === null ) {
			return $result;
		}

		// 4. Neutralize server-rendered <img> tracking pixels (facebook.com/tr,
		//    google-analytics /collect, …). A pixel fires the instant the browser
		//    parses it, before any client stub can act; the stub's
		//    __apc_unblock_premarked_pixels() restores src on consent. An unknown
		//    pixel host is left in place and NOT captured — "unknown" is a
		//    script-only triage bucket (there is no unknown-pixel queue).
		$rewritten = self::pixel_rewrite( $rewritten, $site_host, $self_hosts, $gcm_enabled );

		// 5. Neutralize consent-gated <iframe> embeds (YouTube/Vimeo/Maps/social).
		//    Pointed at about:blank (not removed) — the iframe is a visible region;
		//    the widget stub renders an "allow and load" placeholder and restores
		//    the src on consent (__apc_unblock_iframes).
		$rewritten = self::iframe_rewrite( $rewritten, $site_host, $self_hosts );

		// 6. Restore masked regions.
		$result['html']    = self::unmask_regions( $rewritten, $masks );
		$result['unknown'] = array_keys( $unknown );

		return $result;
	}

	/**
	 * Replace HTML comments and CDATA sections with opaque sentinels so the
	 * script scan cannot see or straddle them. Sentinels use NUL bytes, which
	 * cannot legitimately appear in served HTML.
	 */
	private static function mask_regions( $html, array &$masks ) {
		$idx = 0;
		$cb  = function ( $m ) use ( &$masks, &$idx ) {
			$token            = "\x00APC_MASK_" . $idx . "\x00";
			$masks[ $token ]  = $m[0];
			$idx++;
			return $token;
		};
		// Comments first, then CDATA. Order is irrelevant because sentinels
		// contain no '<', so a later pass cannot match inside one.
		$out = preg_replace_callback( '#<!--.*?-->#s', $cb, $html );
		if ( $out === null ) {
			return $html; // PCRE failure — leave unmasked (scan still safe).
		}
		$out2 = preg_replace_callback( '#<!\[CDATA\[.*?\]\]>#s', $cb, $out );
		return $out2 === null ? $out : $out2;
	}

	private static function unmask_regions( $html, array $masks ) {
		if ( empty( $masks ) ) {
			return $html;
		}
		return strtr( $html, $masks );
	}

	/**
	 * Resolve the hostname of a script src. Handles absolute, protocol-relative
	 * (//host/...), and relative URLs. Relative URLs have no host of their own
	 * and are treated as same-origin (returns the site host).
	 */
	private static function host_of( $src, $site_host ) {
		$src = trim( $src );
		if ( $src === '' ) {
			return '';
		}
		// Protocol-relative.
		if ( strpos( $src, '//' ) === 0 ) {
			$src = 'https:' . $src;
		}
		$parts = wp_parse_url( $src );
		if ( $parts === false ) {
			return '';
		}
		if ( ! empty( $parts['host'] ) ) {
			return strtolower( $parts['host'] );
		}
		// No scheme + no host => relative path => same-origin.
		return $site_host;
	}

	private static function path_of( $src ) {
		$src = trim( $src );
		if ( strpos( $src, '//' ) === 0 ) {
			$src = 'https:' . $src;
		}
		$parts = wp_parse_url( $src );
		if ( $parts === false || ! isset( $parts['path'] ) ) {
			return '';
		}
		return $parts['path'];
	}

	/**
	 * Match a host (+path) against RULES. Mirrors stub matchUrl(): host is a
	 * substring match; the optional path prefix is a startsWith. Returns the
	 * category string, or null if no rule matches.
	 */
	private static function match_category( $host, $path ) {
		foreach ( self::RULES as $rule ) {
			list( $rule_host, $rule_path, $cat ) = $rule;
			if ( strpos( $host, $rule_host ) === false ) {
				continue;
			}
			if ( $rule_path !== null && strpos( $path, $rule_path ) !== 0 ) {
				continue;
			}
			return $cat;
		}
		return null;
	}

	private static function is_bypass_host( $host ) {
		foreach ( self::NECESSARY_BYPASS as $d ) {
			if ( $host === $d || self::ends_with( $host, '.' . $d ) ) {
				return true;
			}
		}
		return false;
	}

	private static function is_google_tag_host( $host ) {
		foreach ( self::GOOGLE_TAG_HOSTS as $g ) {
			if ( strpos( $host, $g ) !== false ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Remove an existing type="..." attribute from an attribute string so the
	 * neutralized tag does not end up with two type attributes.
	 */
	private static function strip_type_attr( $attrs ) {
		$stripped = preg_replace(
			'#\stype\s*=\s*(?:"[^"]*"|\'[^\']*\'|[^\s>]+)#i',
			'',
			$attrs
		);
		return $stripped === null ? $attrs : $stripped;
	}

	/**
	 * Rewrite server-rendered INLINE tracker <script> blocks into inert,
	 * stub-revivable tags on the (already comment/CDATA-masked) HTML. A
	 * <script src> is left for the src pass; only an inline script whose body
	 * carries a known tracker signature is neutralized, with the body left
	 * verbatim so the stub's __apc_unblock_premarked() re-executes it on consent.
	 * Idempotent and self-exempting, exactly like the src pass.
	 */
	private static function inline_rewrite( $masked, $gcm_enabled ) {
		// Whole inline block. (?=[\s/>]) guards `<scriptfoo`; the body is lazy so
		// it stops at the FIRST </script>, which a compliant inline script can
		// never contain literally (it must be escaped), mirroring the browser.
		$pattern = '#<script(?=[\s/>])([^>]*)>(.*?)</script\s*>#is';

		$out = preg_replace_callback(
			$pattern,
			function ( $m ) use ( $gcm_enabled ) {
				$full  = $m[0];
				$attrs = isset( $m[1] ) ? $m[1] : '';
				$body  = isset( $m[2] ) ? $m[2] : '';

				// External script — the src pass owns it.
				if ( preg_match( '#\ssrc\s*=#i', $attrs ) ) {
					return $full;
				}
				// Idempotency + already-neutralized.
				if ( stripos( $attrs, 'data-apc-blocked-by' ) !== false
					|| preg_match( '#type\s*=\s*["\']?text/apc-blocked#i', $attrs ) ) {
					return $full;
				}
				// APC's own inline tag.
				if ( stripos( $attrs, 'data-apc-key' ) !== false
					|| stripos( $attrs, 'data-apc-core' ) !== false ) {
					return $full;
				}
				// Only executable JS bodies are in scope; data blocks
				// (application/json, application/ld+json, importmap, templates…)
				// are left byte-identical.
				if ( ! self::is_executable_inline_type( $attrs ) ) {
					return $full;
				}

				$cat = self::match_inline_category( $body, $gcm_enabled );
				if ( $cat === null ) {
					return $full;
				}

				$clean = trim( self::strip_type_attr( $attrs ) );

				$rebuilt = '<script';
				if ( $clean !== '' ) {
					$rebuilt .= ' ' . $clean;
				}
				$rebuilt .= ' type="text/apc-blocked"';
				$rebuilt .= ' data-apc-cat="' . $cat . '"';
				$rebuilt .= ' data-apc-blocked-by="server">';
				$rebuilt .= $body;
				$rebuilt .= '</script>';

				return $rebuilt;
			},
			$masked
		);

		// PCRE failure (e.g. backtrack limit) => keep the input unchanged.
		return $out === null ? $masked : $out;
	}

	/**
	 * Neutralize server-rendered <img> tracking pixels on the (already masked)
	 * HTML. Mirrors the <script src> pass: resolve the host, skip
	 * same-origin/self/necessary/GCM-Google, and for a known-tracker host stash
	 * the src in data-apc-src, drop src, and stamp data-apc-cat +
	 * data-apc-blocked-by="server". Only QUOTED src is matched (an unquoted
	 * src is the documented fail-safe bound — left verbatim). Idempotent: a
	 * neutralized pixel no longer has a src, so a second pass cannot match it.
	 */
	private static function pixel_rewrite( $masked, $site_host, $self_hosts, $gcm_enabled ) {
		$pattern = '#<img(?=[\s/>])([^>]*?)\ssrc\s*=\s*(?:"([^"]*)"|\'([^\']*)\')([^>]*)>#i';

		$out = preg_replace_callback(
			$pattern,
			function ( $m ) use ( $site_host, $self_hosts, $gcm_enabled ) {
				$full = $m[0];

				// Idempotency + never re-touch a neutralized pixel.
				if ( stripos( $full, 'data-apc-blocked-by' ) !== false ) {
					return $full;
				}
				// APC's own markers — never touch.
				if ( stripos( $full, 'data-apc-key' ) !== false
					|| stripos( $full, 'data-apc-core' ) !== false ) {
					return $full;
				}

				$pre  = isset( $m[1] ) ? $m[1] : '';
				$src  = ( isset( $m[2] ) && $m[2] !== '' ) ? $m[2] : ( isset( $m[3] ) ? $m[3] : '' );
				$post = isset( $m[4] ) ? $m[4] : '';

				$host = self::host_of( $src, $site_host );

				// Relative/same-origin, self host, necessary-bypass, or (under
				// GCM) a Google tag host: leave the pixel alone.
				if ( $host === '' || $host === $site_host ) {
					return $full;
				}
				if ( isset( $self_hosts[ $host ] ) ) {
					return $full;
				}
				if ( self::is_bypass_host( $host ) ) {
					return $full;
				}
				if ( $gcm_enabled && self::is_google_tag_host( $host ) ) {
					return $full;
				}

				$cat = self::match_category( $host, self::path_of( $src ) );
				if ( $cat === null ) {
					// Unknown pixel host: leave in place, do NOT capture.
					return $full;
				}

				// Rebuild the tag WITHOUT src. Drop a trailing self-closing
				// slash so it never lands mid-attribute-list.
				$attrs = rtrim( trim( $pre . $post ) );
				if ( $attrs !== '' && substr( $attrs, -1 ) === '/' ) {
					$attrs = rtrim( substr( $attrs, 0, -1 ) );
				}

				$safe_src = htmlspecialchars(
					html_entity_decode( $src, ENT_QUOTES, 'UTF-8' ),
					ENT_QUOTES,
					'UTF-8'
				);

				$rebuilt = '<img';
				if ( $attrs !== '' ) {
					$rebuilt .= ' ' . $attrs;
				}
				$rebuilt .= ' data-apc-src="' . $safe_src . '"';
				$rebuilt .= ' data-apc-cat="' . $cat . '"';
				$rebuilt .= ' data-apc-blocked-by="server">';

				return $rebuilt;
			},
			$masked
		);

		return $out === null ? $masked : $out;
	}

	/**
	 * Neutralize consent-gated third-party embed <iframe> tags on the (masked)
	 * HTML. Unlike scripts/pixels the iframe is a visible region, so the src is
	 * REPLACED with about:blank (not removed) and the original stashed in
	 * data-apc-src; the stub renders a placeholder and restores it on consent.
	 * Only KNOWN embed hosts (IFRAME_RULES) are gated; quoted src only (fail-safe).
	 * A neutralized iframe already has src="about:blank" + data-apc-blocked-by, so
	 * a second pass matches nothing (idempotent).
	 */
	private static function iframe_rewrite( $masked, $site_host, $self_hosts ) {
		$pattern = '#<iframe(?=[\s/>])([^>]*?)\ssrc\s*=\s*(?:"([^"]*)"|\'([^\']*)\')([^>]*)>#i';

		$out = preg_replace_callback(
			$pattern,
			function ( $m ) use ( $site_host, $self_hosts ) {
				$full = $m[0];

				if ( stripos( $full, 'data-apc-blocked-by' ) !== false ) {
					return $full;
				}
				if ( stripos( $full, 'data-apc-key' ) !== false
					|| stripos( $full, 'data-apc-core' ) !== false ) {
					return $full;
				}

				$pre  = isset( $m[1] ) ? $m[1] : '';
				$src  = ( isset( $m[2] ) && $m[2] !== '' ) ? $m[2] : ( isset( $m[3] ) ? $m[3] : '' );
				$post = isset( $m[4] ) ? $m[4] : '';

				if ( $src === '' || strtolower( trim( $src ) ) === 'about:blank' ) {
					return $full;
				}

				$host = self::host_of( $src, $site_host );
				if ( $host === '' || $host === $site_host ) {
					return $full;
				}
				if ( isset( $self_hosts[ $host ] ) ) {
					return $full;
				}
				if ( self::is_bypass_host( $host ) ) {
					return $full;
				}

				$cat = self::match_iframe( $host, self::path_of( $src ) );
				if ( $cat === null ) {
					return $full; // not a known embed: leave in place
				}

				$safe_src = htmlspecialchars(
					html_entity_decode( $src, ENT_QUOTES, 'UTF-8' ),
					ENT_QUOTES,
					'UTF-8'
				);

				$rebuilt = '<iframe';
				if ( $pre !== '' ) {
					$rebuilt .= $pre;
				}
				$rebuilt .= ' src="about:blank"';
				if ( $post !== '' ) {
					$rebuilt .= $post;
				}
				$rebuilt .= ' data-apc-src="' . $safe_src . '"';
				$rebuilt .= ' data-apc-cat="' . $cat . '"';
				$rebuilt .= ' data-apc-blocked-by="server">';

				return $rebuilt;
			},
			$masked
		);

		return $out === null ? $masked : $out;
	}

	/**
	 * Match an embed host (+path) against IFRAME_RULES. Same semantics as
	 * match_category (host substring; optional path prefix). Returns category or null.
	 */
	private static function match_iframe( $host, $path ) {
		foreach ( self::IFRAME_RULES as $rule ) {
			list( $rule_host, $rule_path, $cat ) = $rule;
			if ( strpos( $host, $rule_host ) === false ) {
				continue;
			}
			if ( $rule_path !== null && strpos( $path, $rule_path ) !== 0 ) {
				continue;
			}
			return $cat;
		}
		return null;
	}

	/**
	 * Category for an INLINE <script> body, or null if it carries no known
	 * tracker signature. Mirrors classifyInlineScript() in tracker-rules.ts:
	 * case-sensitive substring on INLINE_SIGNATURES; a Google token returns null
	 * under GCM (Consent Mode governs it).
	 */
	private static function match_inline_category( $body, $gcm_enabled ) {
		if ( ! is_string( $body ) || $body === '' ) {
			return null;
		}
		foreach ( self::INLINE_SIGNATURES as $sig ) {
			list( $needle, $cat, $is_google ) = $sig;
			if ( strpos( $body, $needle ) === false ) {
				continue;
			}
			if ( $is_google && $gcm_enabled ) {
				return null;
			}
			return $cat;
		}
		return null;
	}

	/**
	 * An inline <script> is JS CODE when it has no type, an empty type, or a
	 * recognized JS mimetype. Any other type (application/json, application/
	 * ld+json, text/template, importmap, speculationrules…) is DATA, not code,
	 * and must be left byte-identical. Mirrors isExecutableInlineType() in TS.
	 */
	private static function is_executable_inline_type( $attrs ) {
		if ( ! preg_match( '#\btype\s*=\s*("([^"]*)"|\'([^\']*)\'|([^\s>]+))#i', $attrs, $m ) ) {
			return true;
		}
		$val = '';
		if ( isset( $m[2] ) && $m[2] !== '' ) {
			$val = $m[2];
		} elseif ( isset( $m[3] ) && $m[3] !== '' ) {
			$val = $m[3];
		} elseif ( isset( $m[4] ) ) {
			$val = $m[4];
		}
		$val = strtolower( trim( $val ) );
		if ( $val === '' ) {
			return true;
		}
		return in_array(
			$val,
			array( 'text/javascript', 'application/javascript', 'text/ecmascript', 'application/ecmascript', 'module' ),
			true
		);
	}

	private static function ends_with( $haystack, $needle ) {
		$len = strlen( $needle );
		if ( $len === 0 ) {
			return true;
		}
		return substr( $haystack, -$len ) === $needle;
	}
}

endif;
