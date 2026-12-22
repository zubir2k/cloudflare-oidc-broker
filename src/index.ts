import { Env, ClientRecord, UserMappingRecord, BrokerSession, DownstreamAuthCode } from './types';
import { getProvider, getProviderCredentials, getRegisteredProviders } from './providers';
import { getIssuer } from './utils/origin';
import { getOidcConfiguration, getJwks } from './utils/oidc';
import { verifyPkce } from './utils/pkce';
import { generateBrokerSub } from './utils/subHash';
import { mintDownstreamIdToken, signSessionCookie, verifySessionCookie, getPublicKeyFromPrivate } from './utils/jwt';
import { verifyCloudflareAccess } from './utils/access';
import { parseClientCredentials } from './utils/clientAuth';
import { renderAccessDeniedHtml } from './views/errorPage';
import { renderAdminConsoleHtml } from './views/adminConsole';
import { renderFormPostHtml, renderFormPostErrorHtml } from './views/formPost';

// Server-side secure secret generator fallback
function generateSecureSecret(length = 48): string {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-';
  const randomValues = new Uint8Array(length);
  crypto.getRandomValues(randomValues);

  let secret = '';
  for (let i = 0; i < length; i++) {
    secret += chars[randomValues[i] % chars.length];
  }
  return secret;
}

// Inject global security headers (immutable-safe for Cloudflare Workers)
function addSecurityHeaders(response: Response): Response {
  const newHeaders = new Headers(response.headers);
  newHeaders.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  newHeaders.set('X-Content-Type-Options', 'nosniff');
  newHeaders.set('Referrer-Policy', 'no-referrer');
  
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: newHeaders
  });
}

// Restrictive CORS (immutable-safe, never use '*' for sensitive endpoints)
function addCorsHeaders(response: Response, allowedOrigin?: string): Response {
  const newHeaders = new Headers(response.headers);
  if (allowedOrigin) {
    newHeaders.set('Access-Control-Allow-Origin', allowedOrigin);
  }
  newHeaders.set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  newHeaders.set('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: newHeaders
  });
}

// ----------------------------------------------------------------
// Audit log helper — 90-day retention, never breaks auth flow
// ----------------------------------------------------------------
// Audit-log IP handling: IPv4 is stored as received. IPv6 is cut to its /64 prefix: that is the
// per-subscriber boundary, and it drops the interface ID (which can embed a device MAC via EUI-64).
function truncateIp(ip: string): string {
  if (!ip.includes(':')) return ip;
  let addr = ip.split('%')[0].toLowerCase();                       // drop zone id (fe80::1%eth0)
  const mapped = addr.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (mapped) return mapped[1];                                    // IPv4-mapped -> plain IPv4
  const tail = addr.match(/(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (tail) {                                                      // embedded IPv4 -> two hex groups
    const n = tail.slice(1).map(Number);
    addr = addr.slice(0, tail.index) + ((n[0] << 8) | n[1]).toString(16) + ':' + ((n[2] << 8) | n[3]).toString(16);
  }
  const halves = addr.split('::');
  if (halves.length > 2) return '';
  const head = halves[0] ? halves[0].split(':') : [];
  const rest = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - rest.length;
  if (halves.length === 1 ? head.length !== 8 : missing < 0) return '';
  const groups = halves.length === 2 ? [...head, ...Array(missing).fill('0'), ...rest] : head;
  if (groups.some(g => !/^[0-9a-f]{1,4}$/.test(g))) return '';     // malformed: store nothing
  return groups.slice(0, 4).map(g => g.replace(/^0+(?=.)/, '')).join(':') + '::/64';
}
type WaitCtx = { waitUntil(p: Promise<unknown>): void };

// Strip control chars (log-line forgery) and cap length of request-derived fields
const clean = (v?: string, max = 128) =>
  v ? v.replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, max) : v;

async function logEvent(env: Env, request: Request, params: {
  event: string;
  client_id?: string;
  provider?: string;
  identifier?: string;
  username?: string;
  status?: string;
  detail?: string;
  admin_email?: string;
}) {
  const ip      = truncateIp(request.headers.get('CF-Connecting-IP') || '');
  const country = request.headers.get('CF-IPCountry') || '';

  let masked = params.identifier || '';
  if (masked.endsWith('@mydid.local')) {
    const hash = masked.replace('@mydid.local', '');
    masked = 'nric-' + hash.slice(0, 1) + '...' + hash.slice(-1);
  } else if (masked.includes('@')) {
    const [local = '', domain = ''] = masked.split('@');
    const [domainName = '', ...tld] = domain.split('.');
    masked = (local[0] || '') + '***@' + (domainName[0] || '') + '***' +
             (tld.length ? '.' + tld.join('.') : '');
  }

  try {
    await env.DB.prepare(`
      INSERT INTO audit_logs (event, client_id, provider, identifier, username, ip, country, status, detail, admin_email)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      clean(params.event),
      clean(params.client_id)   || null,
      clean(params.provider)    || null,
      clean(masked)             || null,
      clean(params.username)    || null,
      clean(ip)                 || null,
      clean(country)            || null,
      clean(params.status)      || null,
      clean(params.detail, 256) || null,
      clean(params.admin_email) || null
    ).run();
  } catch (err: any) {
    console.error('[audit] log write failed:', err?.message);
  }
}

export default {
  // Daily retention purge (cron in wrangler.toml) - keeps it off the /api/logs read path
  async scheduled(_controller: unknown, env: Env, ctx: WaitCtx) {
    ctx.waitUntil(
      env.DB.prepare("DELETE FROM audit_logs WHERE timestamp < datetime('now', '-90 days')").run()
    );
  },

  async fetch(request: Request, env: Env, ctx: WaitCtx): Promise<Response> {
    const url = new URL(request.url);
    const pathname = url.pathname.replace(/\/+$/, '');
    const issuer = getIssuer(request, env);

    // -------------------------------------------------------------
    // CORS Preflight Handler
    // -------------------------------------------------------------
    if (request.method === 'OPTIONS') {
      return addSecurityHeaders(new Response(null, { status: 204 }));
    }

    // -------------------------------------------------------------
    // 0. Favicon Handler (Emoji 🔐)
    // -------------------------------------------------------------
    if (pathname === '/favicon.ico') {
      const emojiFavicon = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><text y="80" font-size="80">🔐</text></svg>';
      return addSecurityHeaders(new Response(emojiFavicon, {
        headers: {
          'Content-Type': 'image/svg+xml',
          'Cache-Control': 'public, max-age=86400'
        }
      }));
    }

    // -------------------------------------------------------------
    // 1. OIDC Discovery Document
    // -------------------------------------------------------------
    if (pathname === '/.well-known/openid-configuration') {
      return addSecurityHeaders(Response.json(getOidcConfiguration(issuer)));
    }

    // -------------------------------------------------------------
    // 2. JWKS Public Keys
    // -------------------------------------------------------------
    if (pathname === '/.well-known/jwks.json') {
      return addSecurityHeaders(await getJwks(env));
    }

    // -------------------------------------------------------------
    // 3. Downstream Authorization -> Redirect to Upstream Provider
    // -------------------------------------------------------------
    if (pathname === '/authorize') {
      // RFC 9101 signed request objects are not supported.
      // Reject any request carrying a 'request' parameter to prevent forged claims.
      if (url.searchParams.has('request') || url.searchParams.has('request_uri')) {
        return addSecurityHeaders(Response.json(
          { error: 'invalid_request', error_description: 'request objects are not supported' },
          { status: 400 }
        ));
      }
      const requestClaims = {};
      const getParam = (key: string) => requestClaims[key] !== undefined ? requestClaims[key] : url.searchParams.get(key);

      const responseType = getParam('response_type');
      if (responseType !== 'code') {
        return addSecurityHeaders(Response.json({
          error: 'unsupported_response_type',
          error_description: 'Only authorization code flow (response_type=code) is supported.'
        }, { status: 400 }));
      }

      const clientId = getParam('client_id');
      const redirectUri = getParam('redirect_uri');
      const state = getParam('state') || '';
      const nonce = getParam('nonce') || '';
      const codeChallenge = getParam('code_challenge') || '';
      const codeChallengeMethod = getParam('code_challenge_method') || '';
      const prompt = getParam('prompt');
      const maxAgeStr = getParam('max_age');
      const maxAge = maxAgeStr ? parseInt(maxAgeStr, 10) : undefined;
      const responseMode = (getParam('response_mode') || 'query') as 'query' | 'form_post';

      if (!clientId || !redirectUri) {
        return addSecurityHeaders(Response.json({
          error: 'invalid_request',
          error_description: 'Missing client_id or redirect_uri'
        }, { status: 400 }));
      }

      const client = await env.DB.prepare('SELECT * FROM clients WHERE client_id = ? AND is_active = 1')
        .bind(clientId)
        .first<ClientRecord>();

      if (!client) {
        ctx.waitUntil(logEvent(env, request, {
          event: 'invalid_client', client_id: clientId,
          status: 'denied', detail: 'Client not found or inactive'
        }));
        return addSecurityHeaders(Response.json({
          error: 'unauthorized_client',
          error_description: 'Unauthorized or inactive client_id'
        }, { status: 403 }));
      }

      const allowedUris: string[] = JSON.parse(client.redirect_uris || '[]');
      if (!allowedUris.includes(redirectUri)) {
        ctx.waitUntil(logEvent(env, request, {
          event: 'invalid_redirect', client_id: clientId,
          status: 'denied', detail: `Unauthorized redirect_uri: ${redirectUri}`
        }));
        return addSecurityHeaders(Response.json({
          error: 'invalid_request',
          error_description: 'Unauthorized redirect_uri'
        }, { status: 400 }));
      }

      let sessionAuthTime: number | undefined = undefined;
      const cookies = request.headers.get('Cookie') || '';
      const sessionMatch = cookies.match(/(?:^|;\s*)user_session=([^;]+)/);
      const cookieData = sessionMatch
        ? await verifySessionCookie(env.BROKER_PRIVATE_KEY_JWK, sessionMatch[1].trim(), issuer)
        : null;
      if (cookieData) {
        const currentTime = Math.floor(Date.now() / 1000);
        const cookieAuthTime = cookieData.authTime;
        const maxAgeSatisfied = maxAge !== undefined && (currentTime - cookieAuthTime) < maxAge;

        if (prompt === 'none') {
          const sessionAccepted = maxAge !== undefined ? maxAgeSatisfied : true;
          if (!sessionAccepted) {
            const errorUrl = new URL(redirectUri);
            errorUrl.searchParams.set('error', 'login_required');
            errorUrl.searchParams.set('error_description', 'User is not authenticated or session has expired');
            if (state) errorUrl.searchParams.set('state', state);
            return addSecurityHeaders(Response.redirect(errorUrl.toString(), 302));
          }
          sessionAuthTime = cookieAuthTime;
        } else if (maxAgeSatisfied) {
          sessionAuthTime = cookieAuthTime;
        }
      } else if (prompt === 'none') {
        const errorUrl = new URL(redirectUri);
        errorUrl.searchParams.set('error', 'login_required');
        errorUrl.searchParams.set('error_description', 'User is not authenticated');
        if (state) errorUrl.searchParams.set('state', state);
        return addSecurityHeaders(Response.redirect(errorUrl.toString(), 302));
      }

      const requirePkce = client.require_pkce !== 0;
      if (requirePkce) {
        if (!codeChallenge || codeChallengeMethod !== 'S256') {
          return addSecurityHeaders(Response.json({
            error: 'invalid_request',
            error_description: 'code_challenge and code_challenge_method=S256 are required'
          }, { status: 400 }));
        }
      } else if (codeChallengeMethod && codeChallengeMethod !== 'S256') {
        return addSecurityHeaders(Response.json({
          error: 'invalid_request',
          error_description: 'Only S256 is supported for code_challenge_method'
        }, { status: 400 }));
      }

      if (responseMode !== 'query' && responseMode !== 'form_post') {
        return addSecurityHeaders(Response.json({
          error: 'invalid_request',
          error_description: 'Unsupported response_mode. Only query or form_post are supported.'
        }, { status: 400 }));
      }

      const brokerSessionId = crypto.randomUUID();
      const upstreamNonce = crypto.randomUUID(); // Generate nonce for upstream ID token validation
      
      const sessionData: BrokerSession = {
        clientId,
        redirectUri,
        state,
        nonce,
        requirePkce,
        codeChallenge,
        codeChallengeMethod,
        responseMode,
        authTime: sessionAuthTime,
        upstreamNonce
      };

      await env.SESSIONS_KV.put(
        `session:${brokerSessionId}`,
        JSON.stringify(sessionData),
        { expirationTtl: 300 }
      );

      const provider = getProvider(client.provider, env);
      const credentials = getProviderCredentials(client.provider, env);
      const upstreamAuthUrl = provider.buildAuthUrl({
        clientId: credentials.clientId,
        redirectUri: `${issuer}/callback`,
        state: brokerSessionId,
        nonce: upstreamNonce
      });

      return addSecurityHeaders(Response.redirect(upstreamAuthUrl, 302));
    }

    // -------------------------------------------------------------
    // 4. Upstream Callback -> Verify User & Issue Downstream Code
    // -------------------------------------------------------------
    if (pathname === '/callback' && (request.method === 'GET' || request.method === 'POST')) {
      let code: string | null = null;
      let brokerSessionId: string | null = null;
      if (request.method === 'POST') {
        const form = await request.formData();
        code = form.get('code') as string | null;
        brokerSessionId = form.get('state') as string | null;
      } else {
        code = url.searchParams.get('code');
        brokerSessionId = url.searchParams.get('state');
      }

      if (!code || !brokerSessionId) {
        return addSecurityHeaders(Response.json({
          error: 'invalid_request',
          error_description: 'Invalid callback parameters'
        }, { status: 400 }));
      }

      const sessionRaw = await env.SESSIONS_KV.get(`session:${brokerSessionId}`);
      if (!sessionRaw) {
        return addSecurityHeaders(Response.json({
          error: 'invalid_request',
          error_description: 'Session expired or invalid'
        }, { status: 403 }));
      }
      const session: BrokerSession = JSON.parse(sessionRaw);
      await env.SESSIONS_KV.delete(`session:${brokerSessionId}`);

      const sessionClient = await env.DB.prepare('SELECT provider FROM clients WHERE client_id = ? AND is_active = 1')
        .bind(session.clientId)
        .first<{ provider: string }>();
      if (!sessionClient) {
        return addSecurityHeaders(Response.json({
          error: 'unauthorized_client',
          error_description: 'Client no longer active'
        }, { status: 403 }));
      }

      const provider = getProvider(sessionClient.provider, env);
      const credentials = getProviderCredentials(sessionClient.provider, env);
      let upstreamUser: Awaited<ReturnType<typeof provider.exchangeCode>>;
      try {
        upstreamUser = await provider.exchangeCode({
          code,
          clientId: credentials.clientId,
          clientSecret: credentials.clientSecret,
          redirectUri: `${issuer}/callback`,
          expectedNonce: session.upstreamNonce // Validate upstream ID token nonce
        });
      } catch (err: any) {
        console.error('Upstream provider error:', err?.message);
        ctx.waitUntil(logEvent(env, request, {
          event: 'login_error', client_id: session.clientId,
          provider: sessionClient.provider, status: 'error',
          detail: err?.message || 'Upstream identity verification failed'
        }));
        return addSecurityHeaders(Response.json({
          error: 'server_error',
          error_description: 'Upstream identity verification failed'
        }, { status: 502 }));
      }

      const mappedUser = await env.DB.prepare(`
        SELECT * FROM user_mappings
        WHERE email = ?
          AND is_active = 1
          AND (client_id = ? OR client_id = '*')
        ORDER BY CASE WHEN client_id = ? THEN 0 ELSE 1 END
        LIMIT 1
      `)
        .bind(upstreamUser.email, session.clientId, session.clientId)
        .first<UserMappingRecord>();

      if (!mappedUser) {
        ctx.waitUntil(logEvent(env, request, {
          event: 'login_denied', client_id: session.clientId,
          provider: sessionClient.provider, identifier: upstreamUser.email,
          status: 'denied'
        }));
        return new Response(renderAccessDeniedHtml(upstreamUser.email, session.redirectUri), {
          status: 403,
          headers: {
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'no-store, no-cache, must-revalidate',
            'Pragma': 'no-cache'
          }
        });
      }
	  
      await env.DB.prepare(
        'UPDATE user_mappings SET last_login = CURRENT_TIMESTAMP, google_sub = COALESCE(google_sub, ?) WHERE id = ?'
      )
        .bind(upstreamUser.sub, mappedUser.id)
        .run();
		
      ctx.waitUntil(logEvent(env, request, {
        event: 'login_success', client_id: session.clientId,
        provider: sessionClient.provider, identifier: upstreamUser.email,
        username: mappedUser.username, status: 'success'
      }));

      // Generate isolated downstream sub to prevent cross-provider collision
      const brokerSub = await generateBrokerSub(
        provider.issuer,
        upstreamUser.sub,
        session.clientId
      );

      const authTime = session.authTime || Math.floor(Date.now() / 1000);
      const brokerCode = crypto.randomUUID();
  	  const codePayload: DownstreamAuthCode = {
	    clientId: session.clientId,
	    sub: brokerSub,
	    email: upstreamUser.email,
	    emailVerified: upstreamUser.email_verified,
	    username: mappedUser.username,
	    name: mappedUser.display_name || upstreamUser.name || mappedUser.username,
	    nonce: session.nonce,
	    requirePkce: session.requirePkce,
	    codeChallenge: session.codeChallenge,
	    codeChallengeMethod: session.codeChallengeMethod,
	    authTime,
	    preferJwtAccessToken: upstreamUser.preferJwtAccessToken === true
	  };

      await env.SESSIONS_KV.put(
        `code:${brokerCode}`,
        JSON.stringify(codePayload),
        { expirationTtl: 120 }
      );

      const sessionToken = await signSessionCookie(env.BROKER_PRIVATE_KEY_JWK, {
        email: upstreamUser.email,
        authTime,
        issuer
      });
      const sessionCookie = `user_session=${sessionToken}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=3600`;

      if (session.responseMode === 'form_post') {
        const error = url.searchParams.get('error');
        if (error) {
          const errorDescription = url.searchParams.get('error_description');
          try {
            const html = renderFormPostErrorHtml(session.redirectUri, error, errorDescription, session.state);
            return addSecurityHeaders(new Response(html, {
              status: 200,
              headers: {
                'Content-Type': 'text/html',
                'Cache-Control': 'no-store, no-cache, must-revalidate',
                'Pragma': 'no-cache',
                'Set-Cookie': sessionCookie
              }
            }));
          } catch (e: any) {
            return addSecurityHeaders(Response.json(
              { error: 'invalid_request', error_description: e.message },
              { status: 400 }
            ));
          }
        }

        try {
          const html = renderFormPostHtml(session.redirectUri, brokerCode, session.state);
          return addSecurityHeaders(new Response(html, {
            status: 200,
            headers: {
              'Content-Type': 'text/html',
              'Cache-Control': 'no-store, no-cache, must-revalidate',
              'Pragma': 'no-cache',
              'Set-Cookie': sessionCookie
            }
          }));
        } catch (e: any) {
          return addSecurityHeaders(Response.json(
            { error: 'invalid_request', error_description: e.message },
            { status: 400 }
          ));
        }
      }

      const targetUrl = new URL(session.redirectUri);
      targetUrl.searchParams.set('code', brokerCode);
      if (session.state) targetUrl.searchParams.set('state', session.state);

      return addSecurityHeaders(new Response(null, {
        status: 302,
        headers: {
          'Location': targetUrl.toString(),
          'Set-Cookie': sessionCookie
        }
      }));
    }

    // -------------------------------------------------------------
    // 5. Downstream Token Endpoint
    // -------------------------------------------------------------
    if (pathname === '/token') {
      // RFC 6749 §3.2: MUST reject non-POST methods
      if (request.method !== 'POST') {
        return addSecurityHeaders(new Response(null, { 
          status: 405, 
          headers: { 'Allow': 'POST' } 
        }));
      }

      // Helper to ensure ALL token responses (success and error) are uncached per RFC 6749 §5.1 & §5.2
      const tokenResponse = (body: any, status: number) => {
        return addSecurityHeaders(Response.json(body, { 
          status,
          headers: {
            'Cache-Control': 'no-store, no-cache, must-revalidate',
            'Pragma': 'no-cache'
          }
        }));
      };

      const { clientId, clientSecret, code, codeVerifier, authMethod } = await parseClientCredentials(request);

      // RFC 6749 §2.3: Reject mixed auth methods
      if (authMethod === 'mixed') {
        return tokenResponse({
          error: 'invalid_request',
          error_description: 'Client must not use multiple authentication methods in a single request'
        }, 400);
      }

      if (!code || !clientId) {
        return tokenResponse({
          error: 'invalid_request',
          error_description: 'Missing code or client_id'
        }, 400);
      }

      const client = await env.DB.prepare('SELECT * FROM clients WHERE client_id = ? AND is_active = 1')
        .bind(clientId)
        .first<ClientRecord>();

      if (!client) {
        return tokenResponse({
          error: 'invalid_client',
          error_description: 'Client not found or inactive'
        }, 401);
      }

      if (client.client_secret && client.client_secret !== clientSecret) {
        return tokenResponse({
          error: 'invalid_client',
          error_description: 'Unauthorized client credentials'
        }, 401);
      }

      const authDataRaw = await env.SESSIONS_KV.get(`code:${code}`);
      if (!authDataRaw) {
        ctx.waitUntil(logEvent(env, request, {
          event: 'token_error', client_id: clientId,
          status: 'denied', detail: 'Code expired or invalid'
        }));        
        return tokenResponse({
          error: 'invalid_grant',
          error_description: 'Code expired or invalid'
        }, 400);
      }
      const authData: DownstreamAuthCode = JSON.parse(authDataRaw);
      await env.SESSIONS_KV.delete(`code:${code}`);

      if (authData.clientId !== clientId) {
        return tokenResponse({
          error: 'invalid_grant',
          error_description: 'Client mismatch'
        }, 400);
      }

      if (authData.requirePkce) {
        if (!authData.codeChallenge) {
          return tokenResponse({
            error: 'invalid_grant',
            error_description: 'PKCE code_challenge was not established for this session'
          }, 400);
        }
        if (!codeVerifier) {
          return tokenResponse({
            error: 'invalid_request',
            error_description: 'Missing code_verifier'
          }, 400);
        }
        const isPkceValid = await verifyPkce(codeVerifier, authData.codeChallenge, authData.codeChallengeMethod || 'S256');
        if (!isPkceValid) {
          ctx.waitUntil(logEvent(env, request, {
            event: 'token_error', client_id: clientId,
            status: 'denied', detail: 'PKCE verification failed'
          }));		
          return tokenResponse({
            error: 'invalid_grant',
            error_description: 'PKCE verification failed'
          }, 400);
        }
      }

      const idToken = await mintDownstreamIdToken({
        sub: authData.sub,
        email: authData.email,
        emailVerified: authData.emailVerified,
        username: authData.username,
        name: authData.name,
        clientId: authData.clientId,
        issuer,
        nonce: authData.nonce,
        authTime: authData.authTime,
        privateKeyJwk: env.BROKER_PRIVATE_KEY_JWK
      });

	  let accessToken: string;

	  if (authData.preferJwtAccessToken) {
	    // PII-safe path: JWT access token — nothing written to KV after this point.
	    // /userinfo will verify it cryptographically using the broker public key.
	    accessToken = await mintDownstreamIdToken({
	  	  sub: authData.sub,
		  email: authData.email,
		  emailVerified: authData.emailVerified,
		  username: authData.username,
		  name: authData.name,
		  clientId: authData.clientId,
		  issuer,
		  nonce: authData.nonce,
		  authTime: authData.authTime,
		  privateKeyJwk: env.BROKER_PRIVATE_KEY_JWK
	    });
	  } else {
	    // Standard opaque path: UUID stored in KV for /userinfo lookup
	    accessToken = crypto.randomUUID();

	    await env.SESSIONS_KV.put(
		  `access_token:${accessToken}`,
		  JSON.stringify({
		    sub: authData.sub,
		    email: authData.email,
		    emailVerified: authData.emailVerified,
		    username: authData.username,
		    name: authData.name
		  }),
		  { expirationTtl: 3600 }
	    );

	    const userTokensKey = `user_tokens:${authData.email}`;
	    const existingIndexRaw = await env.SESSIONS_KV.get(userTokensKey);
	    const existingTokens: string[] = existingIndexRaw ? JSON.parse(existingIndexRaw) : [];
	    existingTokens.push(accessToken);
	    await env.SESSIONS_KV.put(userTokensKey, JSON.stringify(existingTokens), { expirationTtl: 3600 });
	  }
      // RFC 6749 §5.1: Success response
      ctx.waitUntil(logEvent(env, request, {
        event: 'token_issued', client_id: authData.clientId,
        username: authData.username, status: 'success'
      }));	  
      return tokenResponse({
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: 3600,
        id_token: idToken
      }, 200);
    }

    // -------------------------------------------------------------
    // 6. Userinfo Endpoint (OIDC Standard)
    // -------------------------------------------------------------
	if (pathname === '/userinfo') {
	  const authHeader = request.headers.get('authorization') || '';
	  const accessToken = authHeader.replace(/^Bearer\s+/i, '').trim();

	  if (!accessToken) {
		return addSecurityHeaders(Response.json({
		  error: 'unauthorized',
		  error_description: 'Missing access token'
		}, { status: 401 }));
	  }

	  let userData: {
		sub: string;
		email: string;
		emailVerified: boolean;
		username: string;
		name: string;
	  };

	  // JWT access tokens have three dot-separated segments
	  if (accessToken.split('.').length === 3) {
		// JWT path — verify cryptographically, no KV read needed
		try {
		  const { getPublicKeyFromPrivate } = await import('./utils/jwt');
		  const publicKey = await getPublicKeyFromPrivate(env.BROKER_PRIVATE_KEY_JWK);
		  const { jwtVerify } = await import('jose');
		  const { payload } = await jwtVerify(accessToken, publicKey, { issuer });
		  if (payload.aud === 'broker-session' || (Array.isArray(payload.aud) && payload.aud.includes('broker-session'))) throw new Error('session token is not an access token');
		  userData = {
			sub: payload.sub as string,
			email: payload.email as string,
			emailVerified: payload.email_verified as boolean,
			username: payload.preferred_username as string || payload.username as string,
			name: payload.name as string
		  };
		} catch {
		  return addSecurityHeaders(Response.json({
			error: 'invalid_token',
			error_description: 'Token expired or invalid'
		  }, { status: 401 }));
		}
	  } else {
		// Opaque path — KV lookup (standard providers: Google, GitHub, etc.)
		const cachedRaw = await env.SESSIONS_KV.get(`access_token:${accessToken}`);
		if (!cachedRaw) {
		  return addSecurityHeaders(Response.json({
			error: 'invalid_token',
			error_description: 'Token expired or invalid'
		  }, { status: 401 }));
		}
		userData = JSON.parse(cachedRaw);
	  }

	  return addSecurityHeaders(Response.json({
		sub: userData.sub,
		email: userData.email,
		email_verified: userData.emailVerified === true,
		username: userData.username,
		preferred_username: userData.username,
		name: userData.name
	  }, {
		headers: {
		  'Cache-Control': 'no-store, no-cache, must-revalidate',
		  'Pragma': 'no-cache'
		}
	  }));
	}

    // -------------------------------------------------------------
    // 7. Token Revocation Endpoint (RFC 7009)
    // -------------------------------------------------------------
    if (pathname === '/revoke' && request.method === 'POST') {
      const { clientId, clientSecret, token, authMethod } = await parseClientCredentials(request);

      if (authMethod === 'mixed') {
        return addSecurityHeaders(Response.json({
          error: 'invalid_request',
          error_description: 'Client must not use multiple authentication methods'
        }, { status: 400 }));
      }

      if (!token) {
        return addSecurityHeaders(Response.json({
          error: 'invalid_request',
          error_description: 'Missing token parameter'
        }, { status: 400 }));
      }

      if (clientId) {
        const client = await env.DB.prepare('SELECT * FROM clients WHERE client_id = ? AND is_active = 1')
          .bind(clientId)
          .first<ClientRecord>();

        if (!client || (client.client_secret && client.client_secret !== clientSecret)) {
          return addSecurityHeaders(Response.json({
            error: 'invalid_client',
            error_description: 'Unauthorized client credentials'
          }, { status: 401 }));
        }
      }

	  if (token.split('.').length !== 3) {
	    await env.SESSIONS_KV.delete(`access_token:${token}`);
	  }
      return addSecurityHeaders(new Response(null, { status: 200 }));
    }

    // -------------------------------------------------------------
    // 8. Logout Endpoint (RP-Initiated Single Logout)
    // -------------------------------------------------------------
    if (pathname === '/logout') {
      const postLogoutRedirectUri = url.searchParams.get('post_logout_redirect_uri');
      const idTokenHint = url.searchParams.get('id_token_hint');

      let logoutEmail: string | undefined;

      if (idTokenHint) {
        try {
          const publicKey = await getPublicKeyFromPrivate(env.BROKER_PRIVATE_KEY_JWK);
          const { compactVerify } = await import('jose');
          const { payload } = await compactVerify(idTokenHint, publicKey, { algorithms: ['RS256'] });
          const claims = JSON.parse(new TextDecoder().decode(payload));
          if (
            claims &&
            typeof claims === 'object' &&
            claims.iss === issuer &&
            typeof claims.email === 'string' &&
            claims.email.length > 0 &&
            claims.aud !== 'broker-session' &&
            !(Array.isArray(claims.aud) && claims.aud.includes('broker-session'))
          ) {
            logoutEmail = claims.email;
          }
        } catch {
          // Ignore invalid, malformed, or unverifiable id_token_hint
        }
      }

      if (!logoutEmail) {
        const logoutCookies = request.headers.get('Cookie') || '';
        const logoutSessionMatch = logoutCookies.match(/(?:^|;\s*)user_session=([^;]+)/);
        if (logoutSessionMatch) {
          const verified = await verifySessionCookie(
            env.BROKER_PRIVATE_KEY_JWK,
            logoutSessionMatch[1].trim(),
            issuer
          );
          if (verified) {
            logoutEmail = verified.email;
          }
        }
      }

      if (logoutEmail) {
        const userTokensKey = `user_tokens:${logoutEmail}`;
        const indexRaw = await env.SESSIONS_KV.get(userTokensKey);
        if (indexRaw) {
          try {
            const tokenIds: string[] = JSON.parse(indexRaw);
            await Promise.all([
              ...tokenIds.map(id => env.SESSIONS_KV.delete(`access_token:${id}`)),
              env.SESSIONS_KV.delete(userTokensKey)
            ]);
            console.log(`[Logout] Successfully purged ${tokenIds.length} tokens`);
          } catch (e) {
            console.error('[Logout] Error purging user tokens from KV:', e);
          }
        } else {
          console.log('[Logout] No KV index found. User may have already logged out or session expired.');
        }

        ctx.waitUntil(logEvent(env, request, {
          event: 'logout',
          identifier: logoutEmail,
          status: 'success'
        }));
      } else {
        console.warn('[Logout] No verified session cookie or id_token_hint; skipping token purge and audit log.');
      }

      const clearCookie = 'user_session=; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=0';
	  
      if (postLogoutRedirectUri) {
        const allClients = await env.DB.prepare('SELECT redirect_uris FROM clients WHERE is_active = 1').all<{ redirect_uris: string }>();
        const allAllowedUris = allClients.results.flatMap(c => {
          try { return JSON.parse(c.redirect_uris) as string[]; } catch { return []; }
        });

        const getOrigin = (u: string) => { try { return new URL(u).origin; } catch { return ''; } };
        const requestedOrigin = getOrigin(postLogoutRedirectUri);
        const isAllowed = !!requestedOrigin && allAllowedUris.some(u => getOrigin(u) === requestedOrigin);

        if (!isAllowed) {
          return addSecurityHeaders(new Response('Invalid post_logout_redirect_uri: not registered for any active client.', { 
            status: 400,
            headers: { 'Cache-Control': 'no-store' }
          }));
        }

        return addSecurityHeaders(new Response(null, {
          status: 302,
          headers: {
            'Location': postLogoutRedirectUri,
            'Set-Cookie': clearCookie,
            'Cache-Control': 'no-store'
          }
        }));
      }

      return addSecurityHeaders(new Response('You have been logged out.', {
        headers: {
          'Content-Type': 'text/plain; charset=utf-8',
          'Set-Cookie': clearCookie,
          'Cache-Control': 'no-store'
        }
      }));
    }

    // -------------------------------------------------------------
    // 9. Zero Trust Protected Admin Console & APIs
    // -------------------------------------------------------------
    if (pathname.startsWith(env.ADMIN_ROUTE_PATH)) {
      const cfAccessEmail = request.headers.get('Cf-Access-Authenticated-User-Email');
      const authHeader = request.headers.get('Authorization');
      const hasValidToken = !!(env.ADMIN_API_TOKEN && authHeader === `Bearer ${env.ADMIN_API_TOKEN}`);

      if (!cfAccessEmail && !hasValidToken) {
        return addSecurityHeaders(new Response('Unauthorized: Missing valid Cloudflare Access session or Admin API Token.', { status: 401 }));
      }

      let accessUserEmail = cfAccessEmail || 'admin';
      if (cfAccessEmail) {
        const accessUser = await verifyCloudflareAccess(request, env);
        if (accessUser?.email) {
          accessUserEmail = accessUser.email;
        }
      }

      const apiPath = pathname.replace(env.ADMIN_ROUTE_PATH, '');

      if (apiPath === '/api/data' && request.method === 'GET') {
        const clients = await env.DB.prepare('SELECT * FROM clients ORDER BY created_at DESC').all();
        const mappings = await env.DB.prepare('SELECT * FROM user_mappings ORDER BY created_at DESC').all();
        return addSecurityHeaders(Response.json({
          clients: clients.results.map((c: any) => ({ ...c, redirect_uris: JSON.parse(c.redirect_uris || '[]') })),
          mappings: mappings.results
        }));
      }

      if (apiPath === '/api/providers' && request.method === 'GET') {
        return addSecurityHeaders(Response.json(getRegisteredProviders(env)));
      }

      if (apiPath === '/api/clients' && request.method === 'POST') {
        const b = (await request.json()) as any;

        if (!b.client_id || typeof b.client_id !== 'string' || !b.client_name || typeof b.client_name !== 'string') {
          return addSecurityHeaders(Response.json({ error: 'invalid_request', error_description: 'client_id and client_name are required strings' }, { status: 400 }));
        }
        if (!Array.isArray(b.redirect_uris) || b.redirect_uris.length === 0) {
          return addSecurityHeaders(Response.json({ error: 'invalid_request', error_description: 'redirect_uris must be a non-empty array' }, { status: 400 }));
        }

        let finalSecret = (b.client_secret || '').trim();
        if (!finalSecret) {
          finalSecret = generateSecureSecret(48);
          console.log(`[SECURITY] Auto-generated 48-char secret for client: ${b.client_id}`);
        } else if (finalSecret.length < 32) {
          return addSecurityHeaders(Response.json({
            error: 'invalid_request',
            error_description: 'Custom client_secret must be at least 32 characters long for security'
          }, { status: 400 }));
        }

        await env.DB.prepare('INSERT OR REPLACE INTO clients (client_id, client_name, client_secret, redirect_uris, provider, require_pkce, is_active) VALUES (?, ?, ?, ?, ?, ?, ?)')
          .bind(b.client_id.trim(), b.client_name.trim(), finalSecret, JSON.stringify(b.redirect_uris), b.provider || 'google', b.require_pkce !== undefined ? (b.require_pkce ? 1 : 0) : 1, b.is_active ? 1 : 0)
          .run();
        ctx.waitUntil(logEvent(env, request, {
          event: 'client_created', client_id: b.client_id.trim(),
          status: 'success', admin_email: accessUserEmail
        }));	  
        return addSecurityHeaders(Response.json({ success: true }));
      }

      if (apiPath.startsWith('/api/clients/') && request.method === 'DELETE') {
        const id = decodeURIComponent(apiPath.replace('/api/clients/', ''));
        await env.DB.prepare('DELETE FROM clients WHERE client_id = ?').bind(id).run();
        ctx.waitUntil(logEvent(env, request, {
          event: 'client_deleted', client_id: id,
          status: 'success', admin_email: accessUserEmail
        }));
        return addSecurityHeaders(Response.json({ success: true }));
      }

	  if (apiPath === '/api/mappings' && request.method === 'POST') {
	    const b = (await request.json()) as any;

	    if (!b.email || typeof b.email !== 'string') {
		  return addSecurityHeaders(Response.json({
		    error: 'invalid_request',
		    error_description: 'email is required'
		  }, { status: 400 }));
	    }
	    if (!b.username || typeof b.username !== 'string') {
		  return addSecurityHeaders(Response.json({
		    error: 'invalid_request',
		    error_description: 'username is required'
		  }, { status: 400 }));
	    }

	    const targetClient = b.client_id || '*';
	    const originalClient = b.original_client_id;

	    // Resolve the identifier — if the targeted client uses mydigitalid provider,
	    // treat a raw numeric input as an NRIC and hash it to the synthetic email.
	    // If the input already contains '@' it's passed through untouched
	    // (admin pasted a pre-hashed value or re-saving an existing mapping).
		let resolvedEmail = (b.email || '').trim();

		if (resolvedEmail.toUpperCase().startsWith('NRIC-')) {
		  const cleaned = resolvedEmail.slice(5).replace(/[^0-9]/g, '');
		  if (cleaned.length < 12) {
			return addSecurityHeaders(Response.json({
			  error: 'invalid_request',
			  error_description: 'Invalid NRIC — must be 12 digits after NRIC- prefix'
			}, { status: 400 }));
		  }
		  if (!env.MYDIGITALID_NRIC_SALT) {
			return addSecurityHeaders(Response.json({
			  error: 'server_error',
			  error_description: 'MYDIGITALID_NRIC_SALT is not configured'
			}, { status: 500 }));
		  }
		  const encoder = new TextEncoder();
		  const data = encoder.encode(cleaned + env.MYDIGITALID_NRIC_SALT);  // salt is NRIC-specific
		  const digest = await crypto.subtle.digest('SHA-256', data);
		  const hex = Array.from(new Uint8Array(digest))
			.map(b => b.toString(16).padStart(2, '0')).join('');
		  resolvedEmail = `${hex}@mydid.local`;

		// Future identifiers follow same pattern with their own logic
		// } else if (resolvedEmail.toUpperCase().startsWith('PHONE-')) {
		//   ...

		} else {
		  resolvedEmail = resolvedEmail.toLowerCase();
		}

	    if (originalClient && originalClient !== targetClient) {
		  await env.DB.prepare('DELETE FROM user_mappings WHERE email = ? AND client_id = ?')
		    .bind(resolvedEmail, originalClient).run();
	    }

	    await env.DB.prepare(`
		  INSERT INTO user_mappings (email, client_id, username, display_name, is_active)
		  VALUES (?, ?, ?, ?, ?)
		  ON CONFLICT(email, client_id) DO UPDATE SET
		    username = excluded.username,
		    display_name = excluded.display_name,
		    is_active = excluded.is_active
	    `)
		  .bind(resolvedEmail, targetClient, b.username.trim(), (b.display_name || '').trim(), b.is_active ? 1 : 0)
		  .run();

        ctx.waitUntil(logEvent(env, request, {
          event: 'mapping_created', client_id: targetClient,
          identifier: resolvedEmail, username: b.username.trim(),
          status: 'success', admin_email: accessUserEmail
        }));

	    return addSecurityHeaders(Response.json({ success: true, email: resolvedEmail }));
	  }

      if (apiPath.startsWith('/api/mappings/') && request.method === 'DELETE') {
        const rawParam = decodeURIComponent(apiPath.replace('/api/mappings/', ''));
        const parts = rawParam.split('/');
        const email = parts[0].toLowerCase().trim();
        const clientId = parts[1] ? parts[1].trim() : '*';

        await env.DB.prepare('DELETE FROM user_mappings WHERE email = ? AND client_id = ?')
          .bind(email, clientId)
          .run();

        ctx.waitUntil(logEvent(env, request, {
          event: 'mapping_deleted', client_id: clientId,
          identifier: email, status: 'success', admin_email: accessUserEmail
        }));
		
        return addSecurityHeaders(Response.json({ success: true }));
      }

      if (apiPath === '/api/logs' && request.method === 'GET') {
        const eventFilter  = url.searchParams.get('event') || '';
        const clientFilter = url.searchParams.get('client_id') || '';
        const parsedLimit  = parseInt(url.searchParams.get('limit') || '200', 10);
        const limit    = Math.min(Math.max(Number.isFinite(parsedLimit) ? parsedLimit : 200, 1), 500);
        const beforeId = parseInt(url.searchParams.get('before_id') || '', 10);
        const afterId  = parseInt(url.searchParams.get('after_id') || '', 10);

        let query = 'SELECT * FROM audit_logs WHERE 1=1';
        const binds: any[] = [];
        if (eventFilter)  { query += ' AND event = ?';     binds.push(eventFilter); }
        if (clientFilter) { query += ' AND client_id = ?'; binds.push(clientFilter); }
        if (Number.isFinite(beforeId)) { query += ' AND id < ?'; binds.push(beforeId); }
        if (Number.isFinite(afterId))  { query += ' AND id > ?'; binds.push(afterId); }
        query += ' ORDER BY id DESC LIMIT ?';
        binds.push(limit);

        const logs = await env.DB.prepare(query).bind(...binds).all();
        return addSecurityHeaders(Response.json(logs.results));
      }

      return addSecurityHeaders(new Response(renderAdminConsoleHtml(accessUserEmail, env.ADMIN_ROUTE_PATH), {
        headers: { 'Content-Type': 'text/html; charset=utf-8' }
      }));
    }

    return addSecurityHeaders(new Response('Not Found', { status: 404 }));
  }
};