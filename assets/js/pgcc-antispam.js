/*
 * PureGrace Consent Connector — spam protection (1.11.0).
 *
 * Adds a hidden honeypot field and a signed page token to the site's POST
 * forms, and solves a small background puzzle tied to that token. Nothing is
 * shown to the visitor and nothing is sent anywhere except this site's own
 * REST endpoint. Pure JavaScript SHA-256 (no crypto.subtle) so it also works
 * on sites not served over HTTPS.
 */
(function () {
  'use strict';
  var cfg = window.pgccAntispam;
  if (!cfg || !cfg.tokenUrl) return;

  // ---- SHA-256 (compact, public-domain style implementation) ---------------
  var K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];
  function sha256(ascii) {
    // Input is ASCII only (hex challenge + ':' + digits), so char codes are bytes.
    var bytes = [], i;
    for (i = 0; i < ascii.length; i++) bytes.push(ascii.charCodeAt(i) & 0xff);
    var bitLen = bytes.length * 8;
    bytes.push(0x80);
    while (bytes.length % 64 !== 56) bytes.push(0);
    for (i = 7; i >= 0; i--) bytes.push(i >= 4 ? 0 : (bitLen >>> (i * 8)) & 0xff);
    var H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    var W = new Array(64);
    for (var off = 0; off < bytes.length; off += 64) {
      for (i = 0; i < 16; i++) {
        W[i] = (bytes[off + i * 4] << 24) | (bytes[off + i * 4 + 1] << 16) | (bytes[off + i * 4 + 2] << 8) | bytes[off + i * 4 + 3];
      }
      for (i = 16; i < 64; i++) {
        var w15 = W[i - 15], w2 = W[i - 2];
        var s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
        var s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (i = 0; i < 64; i++) {
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var ch = (e & f) ^ (~e & g);
        var t1 = (h + S1 + ch + K[i] + W[i]) | 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
      H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
    }
    return H; // eight 32-bit words, big-endian order
  }
  function leadingZeroBits(H) {
    var bits = 0;
    for (var i = 0; i < 8; i++) {
      var w = H[i] >>> 0;
      if (w === 0) { bits += 32; continue; }
      return bits + Math.clz32(w);
    }
    return bits;
  }
  window.pgccAntispamSha256 = sha256; // exposed for the plugin's own tests

  // ---- Puzzle, solved in small slices so the page never stalls -------------
  function solve(challenge, difficulty, done) {
    var n = 0;
    (function slice() {
      var end = n + 2000;
      for (; n < end; n++) {
        if (leadingZeroBits(sha256(challenge + ':' + n)) >= difficulty) { done(String(n)); return; }
      }
      if (n > 50000000) { done(''); return; }
      setTimeout(slice, 0);
    })();
  }

  var current = null; // { t, s, n }

  function fill(form) {
    if (!current) return;
    var map = { pgcc_as_t: current.t, pgcc_as_s: current.s, pgcc_as_n: current.n };
    for (var k in map) {
      var el = form.querySelector('input[name="' + k + '"]');
      if (el) el.value = map[k];
    }
  }

  function eligible(form) {
    var method = (form.getAttribute('method') || 'get').toLowerCase();
    if (method !== 'post') return false;
    if (form.getAttribute('role') === 'search') return false;
    if (form.id === 'loginform' || form.id === 'adminbarsearch') return false;
    return true;
  }

  function decorate(form) {
    if (form.__pgccAs || !eligible(form)) return;
    form.__pgccAs = true;
    var wrap = document.createElement('div');
    wrap.setAttribute('aria-hidden', 'true');
    wrap.style.cssText = 'position:absolute!important;left:-10000px!important;top:auto!important;width:1px!important;height:1px!important;overflow:hidden!important;';
    wrap.innerHTML =
      '<label>Leave this field empty<input type="text" name="pgcc_hp_website" value="" tabindex="-1" autocomplete="off"></label>';
    form.appendChild(wrap);
    ['pgcc_as_t', 'pgcc_as_s', 'pgcc_as_n'].forEach(function (name) {
      var i = document.createElement('input');
      i.type = 'hidden';
      i.name = name;
      form.appendChild(i);
    });
    fill(form);
  }

  function decorateAll() {
    var forms = document.querySelectorAll('form');
    for (var i = 0; i < forms.length; i++) decorate(forms[i]);
  }

  function fetchToken(url, ok, fail) {
    var xhr = new XMLHttpRequest();
    xhr.open('GET', url + (url.indexOf('?') === -1 ? '?' : '&') + '_=' + Date.now());
    xhr.onload = function () {
      var tok = null;
      if (xhr.status === 200) { try { tok = JSON.parse(xhr.responseText); } catch (e) { tok = null; } }
      if (tok && tok.c && tok.s) ok(tok); else fail();
    };
    xhr.onerror = fail;
    xhr.send();
  }

  function use(tok) {
    solve(tok.c, tok.d, function (nonce) {
      current = { t: String(tok.t), s: tok.s, n: nonce };
      var forms = document.querySelectorAll('form');
      for (var i = 0; i < forms.length; i++) if (forms[i].__pgccAs) fill(forms[i]);
    });
  }

  function refresh() {
    // REST first; admin-ajax if a security plugin has switched REST off.
    fetchToken(cfg.tokenUrl, use, function () {
      if (cfg.tokenUrlAjax) fetchToken(cfg.tokenUrlAjax, use, function () {});
    });
  }

  function start() {
    decorateAll();
    refresh();
    // Tokens last six hours; refresh well inside that for pages left open.
    setInterval(refresh, 20 * 60 * 1000);
    // Forms added later (popups, page builders).
    if (window.MutationObserver) {
      var pending = false;
      new MutationObserver(function () {
        if (pending) return;
        pending = true;
        setTimeout(function () { pending = false; decorateAll(); }, 250);
      }).observe(document.documentElement, { childList: true, subtree: true });
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
