import { SignJWT, importJWK, jwtVerify } from 'jose';

interface MintTokenParams {
  sub: string;
  email: string;
  emailVerified: boolean;
  username: string;
  name: string;
  clientId: string;
  issuer: string;
  nonce?: string;
  authTime?: number;
  privateKeyJwk: string;
}

export async function mintDownstreamIdToken(params: MintTokenParams): Promise<string> {
  const privateKey = await importJWK(JSON.parse(params.privateKeyJwk), 'RS256');
  const privateJwk = JSON.parse(params.privateKeyJwk);
  const now = Math.floor(Date.now() / 1000);
  const tokenAuthTime = params.authTime || now;

  return new SignJWT({
    sub: params.sub,
    email: params.email,
    email_verified: params.emailVerified,
    username: params.username,
    preferred_username: params.username,
    name: params.name,
    auth_time: tokenAuthTime,
    ...(params.nonce ? { nonce: params.nonce } : {})
  })
    .setProtectedHeader({ alg: 'RS256', kid: privateJwk.kid })
    .setIssuer(params.issuer)
    .setAudience(params.clientId)
    .setIssuedAt(now)
    .setExpirationTime(now + 3600)
    .sign(privateKey);
}

// Derives the RS256 public key from the stored private JWK.
// Used by /userinfo to verify JWT access tokens without a KV lookup.
export async function getPublicKeyFromPrivate(privateKeyJwk: string): Promise<KeyLike> {
  const jwk = JSON.parse(privateKeyJwk);
  // Strip private key fields — keep only public components
  const { d, p, q, dp, dq, qi, ...publicJwk } = jwk;
  return importJWK({ ...publicJwk, key_ops: ['verify'] }, 'RS256') as Promise<KeyLike>;
}

const SESSION_COOKIE_AUDIENCE = 'broker-session';

export async function signSessionCookie(
  privateKeyJwk: string,
  params: { email: string; authTime: number; issuer: string }
): Promise<string> {
  const privateJwk = JSON.parse(privateKeyJwk);
  const privateKey = await importJWK(privateJwk, 'RS256');
  const now = Math.floor(Date.now() / 1000);

  return new SignJWT({
    email: params.email,
    authTime: params.authTime
  })
    .setProtectedHeader({ alg: 'RS256', ...(privateJwk.kid ? { kid: privateJwk.kid } : {}) })
    .setIssuer(params.issuer)
    .setAudience(SESSION_COOKIE_AUDIENCE)
    .setIssuedAt(now)
    .setExpirationTime(now + 3600)
    .sign(privateKey);
}

export async function verifySessionCookie(
  privateKeyJwk: string,
  token: string,
  issuer: string
): Promise<{ email: string; authTime: number } | null> {
  try {
    const publicKey = await getPublicKeyFromPrivate(privateKeyJwk);
    const { payload } = await jwtVerify(token, publicKey, {
      issuer,
      audience: SESSION_COOKIE_AUDIENCE,
      algorithms: ['RS256']
    });
    if (
      typeof payload.email !== 'string' ||
      !payload.email ||
      typeof payload.authTime !== 'number' ||
      !Number.isFinite(payload.authTime)
    ) {
      return null;
    }
    return { email: payload.email, authTime: payload.authTime };
  } catch {
    return null;
  }
}
