'use strict';

// Langfuse origin-response edge function: frame headers + SameSite only.
// It no longer signs in as the shared init admin and pushes that NextAuth session into
// the browser; the init admin credentials are not a template input here any more.

exports.handler = async (event) => {
  const response = event.Records[0].cf.response;
  const headers = response.headers;

  // Strip X-Frame-Options
  delete headers['x-frame-options'];

  // Fix CSP frame-ancestors
  if (headers['content-security-policy']) {
    headers['content-security-policy'][0].value =
      headers['content-security-policy'][0].value.replace(/frame-ancestors[^;]*;?/, 'frame-ancestors *;');
  }

  // Rewrite all existing Set-Cookie headers to SameSite=None for iframe compatibility
  if (headers['set-cookie']) {
    headers['set-cookie'] = headers['set-cookie'].map(function(c) {
      var val = c.value;
      val = val.replace(/SameSite=Lax/gi, 'SameSite=None');
      val = val.replace(/SameSite=Strict/gi, 'SameSite=None');
      if (!/SameSite/i.test(val)) {
        val = val.replace(/;(\s*)$/, '; SameSite=None;');
        if (!/SameSite/i.test(val)) {
          val += '; SameSite=None';
        }
      }
      return { key: 'Set-Cookie', value: val };
    });
  }

  return response;
};
