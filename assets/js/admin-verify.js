/**
 * Settings-screen "Verify configuration" button.
 *
 * Enqueued only on the plugin's own options screen. All server values arrive
 * through wp_localize_script as `pgccVerify` (ajaxUrl, nonce, strings) so this
 * file stays static and no markup is printed inline.
 */
( function () {
	'use strict';

	document.addEventListener( 'DOMContentLoaded', function () {
		var btn = document.getElementById( 'pgcc-verify-btn' );
		var out = document.getElementById( 'pgcc-verify-result' );

		if ( ! btn || ! out || typeof pgccVerify === 'undefined' ) {
			return;
		}

		btn.addEventListener( 'click', function () {
			btn.disabled = true;
			out.textContent = pgccVerify.checking;

			var body = new URLSearchParams();
			body.set( 'action', 'pgcc_verify_config' );
			body.set( '_ajax_nonce', pgccVerify.nonce );

			window.fetch( pgccVerify.ajaxUrl, {
				method: 'POST',
				credentials: 'same-origin',
				headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
				body: body.toString()
			} ).then( function ( r ) {
				return r.json();
			} ).then( function ( d ) {
				btn.disabled = false;

				var data = ( d && d.data ) ? d.data : {};
				var ok = !! ( d && d.success );
				var lines = Array.isArray( data.lines ) ? data.lines : [ data.message || pgccVerify.done ];

				out.innerHTML = '';
				lines.forEach( function ( line ) {
					var p = document.createElement( 'div' );
					p.textContent = line;
					p.style.color = ok ? '#1a7f37' : '#b32d2e';
					out.appendChild( p );
				} );
			} ).catch( function () {
				btn.disabled = false;
				out.textContent = pgccVerify.unreachable;
				out.style.color = '#b32d2e';
			} );
		} );
	} );
}() );
