export interface BookItem {
  id: string;
  isbn: string;
  title: string;
  author: string;
  publishedYear: number;
  availableCopies: number;
  createdAt: string;
}

export interface SecurityConfigModel {
  issuer: string;
  accessExpirationMs: number;
  refreshExpirationMs: number;
  clockSkewSeconds: number;
  maxTokenLength: number;
  maxPayloadBytes: number;
  maxBatchSize: number;
  maxIsbnLength: number;
  maxTitleLength: number;
  maxAuthorLength: number;
  revocationEnabled: boolean;
  maxDenylistEntries: number;
  revokeFamilyOnReuse: boolean;
  allowedRoles: string[];
  readRoles: string[];
  writeRoles: string[];
  adminRoles: string[];
}

export const DEFAULT_CONFIG: SecurityConfigModel = {
  issuer: 'library-management-service',
  accessExpirationMs: 300000,
  refreshExpirationMs: 604800000,
  clockSkewSeconds: 30,
  maxTokenLength: 4096,
  maxPayloadBytes: 65536,
  maxBatchSize: 50,
  maxIsbnLength: 20,
  maxTitleLength: 200,
  maxAuthorLength: 120,
  revocationEnabled: true,
  maxDenylistEntries: 10000,
  revokeFamilyOnReuse: true,
  allowedRoles: ['ROLE_LIBRARIAN', 'ROLE_MEMBER'],
  readRoles: ['ROLE_LIBRARIAN', 'ROLE_MEMBER'],
  writeRoles: ['ROLE_LIBRARIAN'],
  adminRoles: ['ROLE_LIBRARIAN'],
};

export const INITIAL_BOOKS: BookItem[] = [
  {
    id: 'book-001',
    isbn: '978-0132350884',
    title: 'Clean Code',
    author: 'Robert C. Martin',
    publishedYear: 2008,
    availableCopies: 4,
    createdAt: '2026-12-10T04:00:00Z',
  },
  {
    id: 'book-002',
    isbn: '978-0201633610',
    title: 'Design Patterns',
    author: 'Erich Gamma et al.',
    publishedYear: 1994,
    availableCopies: 2,
    createdAt: '2026-12-10T04:01:00Z',
  },
  {
    id: 'book-003',
    isbn: '978-0134685991',
    title: 'Effective Java',
    author: 'Joshua Bloch',
    publishedYear: 2018,
    availableCopies: 6,
    createdAt: '2026-12-10T04:02:00Z',
  },
];

export interface RevocationDenylistState {
  revokedJtis: Set<string>;
  rotatedRefreshJtis: Set<string>;
  revokedFamilies: Set<string>;
}

export function createEmptyDenylist(): RevocationDenylistState {
  return {
    revokedJtis: new Set<string>(),
    rotatedRefreshJtis: new Set<string>(),
    revokedFamilies: new Set<string>(),
  };
}

// Ephemeral in-memory WebCrypto HMAC key generated per browser session (zero hardcoded secrets)
let sessionSigningKeyPromise: Promise<CryptoKey> | null = null;

async function getSessionHmacKey(): Promise<CryptoKey> {
  if (!sessionSigningKeyPromise) {
    sessionSigningKeyPromise = crypto.subtle.generateKey(
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign', 'verify']
    );
  }
  return sessionSigningKeyPromise;
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(input: string): Uint8Array<ArrayBuffer> {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((input.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function encodeJsonPart(obj: unknown): string {
  return toBase64Url(new TextEncoder().encode(JSON.stringify(obj)));
}

export type TokenMutationMode =
  | 'valid'
  | 'tampered-signature'
  | 'expired'
  | 'wrong-issuer'
  | 'disallowed-role'
  | 'alg-none'
  | 'oversized';

export interface BrowserTokenPair {
  accessToken: string;
  refreshToken: string;
  familyId: string;
  accessExpiresInMs: number;
  refreshExpiresInMs: number;
}

async function signSingleJwt(
  subject: string,
  roles: string[],
  tokenType: 'access' | 'refresh',
  familyId: string,
  ttlMs: number,
  mode: TokenMutationMode,
  config: SecurityConfigModel
): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  const header =
    mode === 'alg-none'
      ? { alg: 'none', typ: 'JWT' }
      : { alg: 'HS256', typ: 'JWT' };

  const claims = {
    jti: crypto.randomUUID(),
    sub: subject,
    iss: mode === 'wrong-issuer' ? 'untrusted-external-issuer' : config.issuer,
    iat: mode === 'expired' ? nowSec - 600 : nowSec,
    exp: mode === 'expired' ? nowSec - 120 : nowSec + Math.floor(ttlMs / 1000),
    token_type: tokenType,
    family: familyId,
    roles: mode === 'disallowed-role' ? ['ROLE_SUPERADMIN'] : roles,
  };

  const unsigned = `${encodeJsonPart(header)}.${encodeJsonPart(claims)}`;
  if (mode === 'alg-none') {
    return `${unsigned}.`;
  }

  const key = await getSessionHmacKey();
  const sigBytes = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(unsigned));
  let token = `${unsigned}.${toBase64Url(new Uint8Array(sigBytes))}`;

  if (mode === 'tampered-signature') {
    token = token.slice(0, -4) + (token.endsWith('AAAA') ? 'BBBB' : 'AAAA');
  } else if (mode === 'oversized') {
    token = `${token}.${'x'.repeat(config.maxTokenLength + 128)}`;
  }

  return token;
}

export async function issueBrowserTokenPair(
  subject: string,
  roles: string[],
  mode: TokenMutationMode = 'valid',
  config: SecurityConfigModel = DEFAULT_CONFIG,
  existingFamilyId?: string
): Promise<BrowserTokenPair> {
  const familyId = existingFamilyId ?? crypto.randomUUID();
  const accessToken = await signSingleJwt(
    subject,
    roles,
    'access',
    familyId,
    config.accessExpirationMs,
    mode,
    config
  );
  const refreshToken = await signSingleJwt(
    subject,
    roles,
    'refresh',
    familyId,
    config.refreshExpirationMs,
    mode,
    config
  );
  return {
    accessToken,
    refreshToken,
    familyId,
    accessExpiresInMs: config.accessExpirationMs,
    refreshExpiresInMs: config.refreshExpirationMs,
  };
}

export interface DecodedJwtView {
  header: Record<string, unknown> | null;
  payload: Record<string, unknown> | null;
  signatureLength: number;
  totalLength: number;
}

export function decodeJwtForInspection(token: string): DecodedJwtView {
  const trimmed = token.trim();
  const parts = trimmed.split('.');
  if (parts.length < 2) {
    return { header: null, payload: null, signatureLength: 0, totalLength: trimmed.length };
  }
  try {
    const header = JSON.parse(new TextDecoder().decode(fromBase64Url(parts[0]))) as Record<string, unknown>;
    const payload = JSON.parse(new TextDecoder().decode(fromBase64Url(parts[1]))) as Record<string, unknown>;
    return {
      header,
      payload,
      signatureLength: (parts[2] ?? '').length,
      totalLength: trimmed.length,
    };
  } catch {
    return { header: null, payload: null, signatureLength: 0, totalLength: trimmed.length };
  }
}

export interface SimulatedHttpResult {
  status: number;
  statusText: string;
  body: unknown;
  slf4jLog: string;
  updatedBooks?: BookItem[];
  updatedDenylist?: RevocationDenylistState;
  rotatedPair?: BrowserTokenPair;
}

const ALLOWED_BOOK_KEYS = new Set(['isbn', 'title', 'author', 'publishedYear', 'availableCopies']);
const ISBN_REGEX = /^[0-9Xx-]+$/;

function cloneDenylist(d: RevocationDenylistState): RevocationDenylistState {
  return {
    revokedJtis: new Set(d.revokedJtis),
    rotatedRefreshJtis: new Set(d.rotatedRefreshJtis),
    revokedFamilies: new Set(d.revokedFamilies),
  };
}

async function verifyJwtToken(
  token: string,
  expectedType: 'access' | 'refresh' | null,
  config: SecurityConfigModel,
  denylist: RevocationDenylistState
): Promise<
  | { ok: true; jti: string; familyId: string; subject: string; roles: string[]; tokenType: string }
  | { ok: false; message: string; log: string }
> {
  if (!token) {
    return { ok: false, message: 'JWT token is missing or blank', log: 'WARN  JwtTokenProvider - Missing or blank JWT' };
  }
  if (token.length > config.maxTokenLength) {
    return {
      ok: false,
      message: 'JWT token exceeds maximum permitted length',
      log: `WARN  JwtAuthenticationFilter - Oversized token (${token.length} chars > max ${config.maxTokenLength})`,
    };
  }

  const parts = token.split('.');
  if (parts.length !== 3 || !parts[2]) {
    return {
      ok: false,
      message: 'JWT token signature or structure is invalid',
      log: 'WARN  JwtTokenProvider - Rejected unsigned or malformed JWT token',
    };
  }

  let headerObj: Record<string, unknown>;
  let claims: Record<string, unknown>;
  try {
    headerObj = JSON.parse(new TextDecoder().decode(fromBase64Url(parts[0]))) as Record<string, unknown>;
    claims = JSON.parse(new TextDecoder().decode(fromBase64Url(parts[1]))) as Record<string, unknown>;
  } catch {
    return {
      ok: false,
      message: 'JWT token signature or structure is invalid',
      log: 'WARN  JwtTokenProvider - Rejected unreadable JWT token',
    };
  }

  if (headerObj.alg !== 'HS256') {
    return {
      ok: false,
      message: 'JWT token signature or structure is invalid',
      log: `WARN  JwtTokenProvider - Rejected unsupported alg='${String(headerObj.alg)}'`,
    };
  }

  try {
    const key = await getSessionHmacKey();
    const sigValid = await crypto.subtle.verify(
      'HMAC',
      key,
      fromBase64Url(parts[2]),
      new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
    );
    if (!sigValid) {
      return {
        ok: false,
        message: 'JWT token signature or structure is invalid',
        log: 'WARN  JwtTokenProvider - Rejected invalid or tampered JWT signature',
      };
    }
  } catch {
    return {
      ok: false,
      message: 'JWT token signature or structure is invalid',
      log: 'WARN  JwtTokenProvider - Signature verification failed',
    };
  }

  if (claims.iss !== config.issuer) {
    return {
      ok: false,
      message: 'JWT token signature or structure is invalid',
      log: `WARN  JwtTokenProvider - Rejected wrong issuer='${String(claims.iss)}'`,
    };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== 'number' || claims.exp + config.clockSkewSeconds < nowSec) {
    return {
      ok: false,
      message: 'JWT token has expired',
      log: `WARN  JwtTokenProvider - Rejected expired JWT token for subject='${String(claims.sub)}'`,
    };
  }

  const subject = typeof claims.sub === 'string' ? claims.sub : '';
  const jti = typeof claims.jti === 'string' ? claims.jti : '';
  const familyId = typeof claims.family === 'string' ? claims.family : '';
  const tokenType = typeof claims.token_type === 'string' ? claims.token_type : '';
  const roles = Array.isArray(claims.roles) ? claims.roles : [];

  if (!subject || !jti || !familyId) {
    return {
      ok: false,
      message: 'JWT token is missing required identity claims',
      log: 'WARN  JwtTokenProvider - Missing sub, jti, or family claim',
    };
  }

  if (expectedType && tokenType !== expectedType) {
    return {
      ok: false,
      message: `Invalid token type; expected ${expectedType} token`,
      log: `WARN  JwtTokenProvider - Rejected token_type='${tokenType}' (expected '${expectedType}')`,
    };
  }

  if (roles.length === 0 || !roles.every((r) => typeof r === 'string' && config.allowedRoles.includes(r))) {
    return {
      ok: false,
      message: 'JWT token contains unrecognized or disallowed role',
      log: `WARN  JwtTokenProvider - Rejected disallowed roles=${JSON.stringify(roles)}`,
    };
  }

  if (config.revocationEnabled && (denylist.revokedJtis.has(jti) || denylist.revokedFamilies.has(familyId))) {
    return {
      ok: false,
      message: expectedType === 'refresh' ? 'Refresh token has been revoked' : 'JWT token has been revoked',
      log: `WARN  JwtTokenProvider - Rejected revoked ${tokenType} token jti='${jti}' family='${familyId}'`,
    };
  }

  return { ok: true, jti, familyId, subject, roles: roles as string[], tokenType };
}

export async function simulateSpringSecurityPipeline(params: {
  method: 'GET' | 'POST' | 'DELETE';
  path: string;
  authHeader: string;
  rawBody: string;
  books: BookItem[];
  denylist: RevocationDenylistState;
  config: SecurityConfigModel;
}): Promise<SimulatedHttpResult> {
  const { method, path, authHeader, rawBody, books, denylist, config } = params;
  const timestamp = new Date().toISOString();

  // 1. RequestSizeLimitFilter
  const byteLength = new TextEncoder().encode(rawBody).length;
  if (method === 'POST' && byteLength > config.maxPayloadBytes) {
    const msg = `Request payload exceeds maximum allowed size of ${config.maxPayloadBytes} bytes`;
    return {
      status: 413,
      statusText: 'Payload Too Large',
      body: { timestamp, status: 413, error: 'Payload Too Large', message: msg, path },
      slf4jLog: `WARN  RequestSizeLimitFilter - Rejected oversized request payload (${byteLength} bytes > limit ${config.maxPayloadBytes} bytes) on ${method} ${path}`,
    };
  }

  // Public refresh endpoint (/api/v1/auth/refresh)
  if (method === 'POST' && path === '/api/v1/auth/refresh') {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      return {
        status: 400,
        statusText: 'Bad Request',
        body: { timestamp, status: 400, error: 'Bad Request', message: 'Malformed JSON request body or invalid field type', path },
        slf4jLog: `WARN  RestExceptionHandler - Unreadable JSON on POST ${path}`,
      };
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return {
        status: 400,
        statusText: 'Bad Request',
        body: { timestamp, status: 400, error: 'Bad Request', message: 'Expected JSON object payload', path },
        slf4jLog: `WARN  RestExceptionHandler - Invalid root JSON type on POST ${path}`,
      };
    }
    const record = parsed as Record<string, unknown>;
    if (typeof record.refreshToken !== 'string') {
      return {
        status: 400,
        statusText: 'Bad Request',
        body: {
          timestamp,
          status: 400,
          error: 'Bad Request',
          message: "Invalid value type for field 'refreshToken': expected String",
          path,
        },
        slf4jLog: `WARN  RestExceptionHandler - Wrong type for refreshToken`,
      };
    }
    const candidateRefresh = record.refreshToken.trim();
    if (!candidateRefresh) {
      return {
        status: 400,
        statusText: 'Bad Request',
        body: {
          timestamp,
          status: 400,
          error: 'Bad Request',
          message: 'Input validation failed',
          path,
          fieldErrors: { refreshToken: 'Refresh token must not be blank' },
        },
        slf4jLog: `WARN  RestExceptionHandler - Blank refreshToken rejected`,
      };
    }
    if (candidateRefresh.length > config.maxTokenLength) {
      return {
        status: 400,
        statusText: 'Bad Request',
        body: {
          timestamp,
          status: 400,
          error: 'Bad Request',
          message: `Refresh token exceeds maximum permitted length of ${config.maxTokenLength} characters`,
          path,
        },
        slf4jLog: `WARN  AuthService - Rejected oversized refresh token (${candidateRefresh.length} chars)`,
      };
    }

    const verified = await verifyJwtToken(candidateRefresh, 'refresh', config, denylist);
    if (!verified.ok) {
      return {
        status: 401,
        statusText: 'Unauthorized',
        body: { timestamp, status: 401, error: 'Unauthorized', message: verified.message, path },
        slf4jLog: verified.log,
      };
    }

    const nextDenylist = cloneDenylist(denylist);
    if (nextDenylist.rotatedRefreshJtis.has(verified.jti)) {
      if (config.revokeFamilyOnReuse) {
        nextDenylist.revokedFamilies.add(verified.familyId);
      }
      return {
        status: 401,
        statusText: 'Unauthorized',
        body: {
          timestamp,
          status: 401,
          error: 'Unauthorized',
          message: 'Refresh token was already rotated; token family revoked',
          path,
        },
        updatedDenylist: nextDenylist,
        slf4jLog: `ERROR TokenRevocationService - Refresh token reuse detected for subject='${verified.subject}' family='${verified.familyId}'; revoked entire family`,
      };
    }

    nextDenylist.rotatedRefreshJtis.add(verified.jti);
    const rotatedPair = await issueBrowserTokenPair(
      verified.subject,
      verified.roles,
      'valid',
      config,
      verified.familyId
    );
    return {
      status: 200,
      statusText: 'OK',
      body: {
        ...rotatedPair,
        tokenType: 'Bearer',
        subject: verified.subject,
        roles: verified.roles,
      },
      updatedDenylist: nextDenylist,
      rotatedPair,
      slf4jLog: `INFO  AuthService - Rotated refresh token for subject='${verified.subject}' family='${verified.familyId}'`,
    };
  }

  // 2. JwtAuthenticationFilter for protected endpoints
  if (!authHeader) {
    return {
      status: 401,
      statusText: 'Unauthorized',
      body: {
        timestamp,
        status: 401,
        error: 'Unauthorized',
        message: 'Authentication is required to access this resource',
        path,
      },
      slf4jLog: `WARN  JsonAuthenticationEntryPoint - 401 Unauthorized on ${method} ${path} - Authentication is required`,
    };
  }

  if (!authHeader.startsWith('Bearer ')) {
    return {
      status: 401,
      statusText: 'Unauthorized',
      body: { timestamp, status: 401, error: 'Unauthorized', message: 'Authorization header must use Bearer token format', path },
      slf4jLog: `WARN  JwtAuthenticationFilter - Malformed Authorization header on ${method} ${path}`,
    };
  }

  const token = authHeader.slice('Bearer '.length).trim();
  const verifiedAccess = await verifyJwtToken(token, 'access', config, denylist);
  if (!verifiedAccess.ok) {
    return {
      status: 401,
      statusText: 'Unauthorized',
      body: { timestamp, status: 401, error: 'Unauthorized', message: verifiedAccess.message, path },
      slf4jLog: verifiedAccess.log,
    };
  }

  const { subject, roles: userRoles, jti: accessJti } = verifiedAccess;

  // Authenticated logout endpoint
  if (method === 'POST' && path === '/api/v1/auth/logout') {
    const nextDenylist = cloneDenylist(denylist);
    nextDenylist.revokedJtis.add(accessJti);
    let revokedFamily = 'access-only';

    if (rawBody.trim()) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(rawBody);
      } catch {
        return {
          status: 400,
          statusText: 'Bad Request',
          body: { timestamp, status: 400, error: 'Bad Request', message: 'Malformed JSON request body or invalid field type', path },
          slf4jLog: `WARN  RestExceptionHandler - Malformed logout JSON`,
        };
      }
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const rec = parsed as Record<string, unknown>;
        if (rec.refreshToken !== undefined) {
          if (typeof rec.refreshToken !== 'string') {
            return {
              status: 400,
              statusText: 'Bad Request',
              body: { timestamp, status: 400, error: 'Bad Request', message: "Invalid value type for field 'refreshToken': expected String", path },
              slf4jLog: `WARN  RestExceptionHandler - Wrong type for logout refreshToken`,
            };
          }
          const rawRefresh = rec.refreshToken.trim();
          if (!rawRefresh) {
            return {
              status: 400,
              statusText: 'Bad Request',
              body: { timestamp, status: 400, error: 'Bad Request', message: 'Refresh token must not be blank when provided', path },
              slf4jLog: `WARN  AuthService - Blank refreshToken on logout`,
            };
          }
          const verifiedRefresh = await verifyJwtToken(rawRefresh, 'refresh', config, nextDenylist);
          if (!verifiedRefresh.ok) {
            return {
              status: 401,
              statusText: 'Unauthorized',
              body: { timestamp, status: 401, error: 'Unauthorized', message: verifiedRefresh.message, path },
              slf4jLog: verifiedRefresh.log,
            };
          }
          nextDenylist.revokedJtis.add(verifiedRefresh.jti);
          nextDenylist.revokedFamilies.add(verifiedRefresh.familyId);
          revokedFamily = verifiedRefresh.familyId;
        }
      }
    }

    return {
      status: 200,
      statusText: 'OK',
      body: { message: 'Session tokens revoked', subject, revokedFamily },
      updatedDenylist: nextDenylist,
      slf4jLog: `INFO  AuthService - Completed logout revocation for subject='${subject}' family='${revokedFamily}'`,
    };
  }

  // 4. SecurityFilterChain RBAC Enforcement
  const isRead = method === 'GET' && path.startsWith('/api/v1/books');
  const isWrite = (method === 'POST' || method === 'DELETE') && path.startsWith('/api/v1/books');
  const isAdmin = path.startsWith('/api/v1/admin');

  const allowedForRoute = isRead
    ? config.readRoles
    : isWrite
    ? config.writeRoles
    : isAdmin
    ? config.adminRoles
    : config.allowedRoles;

  const hasPermission = userRoles.some((r) => allowedForRoute.includes(r));
  if (!hasPermission) {
    return {
      status: 403,
      statusText: 'Forbidden',
      body: {
        timestamp,
        status: 403,
        error: 'Forbidden',
        message: 'Insufficient role permissions to perform this action',
        path,
      },
      slf4jLog: `WARN  JsonAccessDeniedHandler - 403 Forbidden for principal='${subject}' authorities=${JSON.stringify(userRoles)} on ${method} ${path}`,
    };
  }

  // Admin compromise revocation endpoint
  if (method === 'POST' && path === '/api/v1/admin/tokens/revoke') {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawBody || '{}');
    } catch {
      return {
        status: 400,
        statusText: 'Bad Request',
        body: { timestamp, status: 400, error: 'Bad Request', message: 'Malformed JSON request body or invalid field type', path },
        slf4jLog: `WARN  RestExceptionHandler - Malformed revoke JSON`,
      };
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return {
        status: 400,
        statusText: 'Bad Request',
        body: { timestamp, status: 400, error: 'Bad Request', message: 'Expected JSON object payload', path },
        slf4jLog: `WARN  RestExceptionHandler - Invalid revoke root JSON`,
      };
    }
    const rec = parsed as Record<string, unknown>;
    for (const field of ['token', 'jti', 'familyId', 'reason']) {
      if (rec[field] !== undefined && typeof rec[field] !== 'string') {
        return {
          status: 400,
          statusText: 'Bad Request',
          body: { timestamp, status: 400, error: 'Bad Request', message: `Invalid value type for field '${field}': expected String`, path },
          slf4jLog: `WARN  RestExceptionHandler - Wrong type for '${field}'`,
        };
      }
    }
    const rawToken = typeof rec.token === 'string' ? rec.token.trim() : '';
    const rawJti = typeof rec.jti === 'string' ? rec.jti.trim() : '';
    const rawFamily = typeof rec.familyId === 'string' ? rec.familyId.trim() : '';
    const reason = typeof rec.reason === 'string' && rec.reason.trim() ? rec.reason.trim() : 'admin-compromise-revocation';
    if (!rawToken && !rawJti && !rawFamily) {
      return {
        status: 400,
        statusText: 'Bad Request',
        body: { timestamp, status: 400, error: 'Bad Request', message: 'Provide at least one of token, jti, or familyId to revoke', path },
        slf4jLog: `WARN  AuthService - Empty revocation target rejected`,
      };
    }
    const nextDenylist = cloneDenylist(denylist);
    if (rawToken) {
      const parsedTarget = await verifyJwtToken(rawToken, null, config, denylist);
      if (!parsedTarget.ok) {
        return {
          status: 401,
          statusText: 'Unauthorized',
          body: { timestamp, status: 401, error: 'Unauthorized', message: parsedTarget.message, path },
          slf4jLog: parsedTarget.log,
        };
      }
      nextDenylist.revokedJtis.add(parsedTarget.jti);
    }
    if (rawJti) nextDenylist.revokedJtis.add(rawJti);
    if (rawFamily) nextDenylist.revokedFamilies.add(rawFamily);
    return {
      status: 200,
      statusText: 'OK',
      body: { message: 'Token revocation recorded', revokedBy: subject, reason },
      updatedDenylist: nextDenylist,
      slf4jLog: `WARN  AuthService - Admin principal='${subject}' revoked compromised token/family reason='${reason}'`,
    };
  }

  // 5. Controller Routing & Upfront Validation
  if (method === 'GET' && path === '/api/v1/books') {
    return {
      status: 200,
      statusText: 'OK',
      body: books,
      slf4jLog: `DEBUG JwtAuthenticationFilter - Authenticated principal='${subject}' (${userRoles.join(',')}) -> 200 OK (${books.length} books)`,
    };
  }

  if (method === 'GET' && path === '/api/v1/admin/audit-summary') {
    return {
      status: 200,
      statusText: 'OK',
      body: {
        requestedBy: subject,
        catalogCount: books.length,
        issuer: config.issuer,
        accessExpirationMs: config.accessExpirationMs,
        refreshExpirationMs: config.refreshExpirationMs,
        revocationEnabled: config.revocationEnabled,
        revokedTokenCount: denylist.revokedJtis.size,
        revokedFamilyCount: denylist.revokedFamilies.size,
        allowedRoles: config.allowedRoles,
        maxTokenLength: config.maxTokenLength,
        maxPayloadBytes: config.maxPayloadBytes,
        maxBatchSize: config.maxBatchSize,
      },
      slf4jLog: `INFO  AdminController - Audit summary served to '${subject}'`,
    };
  }

  if (method === 'DELETE' && path.startsWith('/api/v1/books/')) {
    const id = path.slice('/api/v1/books/'.length).trim();
    const target = books.find((b) => b.id === id);
    if (!target) {
      return {
        status: 404,
        statusText: 'Not Found',
        body: { timestamp, status: 404, error: 'Not Found', message: `Book not found with id: ${id}`, path },
        slf4jLog: `WARN  RestExceptionHandler - 404 Not Found for book id='${id}'`,
      };
    }
    const nextBooks = books.filter((b) => b.id !== id);
    return {
      status: 200,
      statusText: 'OK',
      body: { deletedId: target.id, isbn: target.isbn, message: 'Book removed from catalog' },
      updatedBooks: nextBooks,
      slf4jLog: `INFO  CatalogService - Catalog entry deleted id='${target.id}' isbn='${target.isbn}' by principal='${subject}'`,
    };
  }

  if (method === 'POST' && (path === '/api/v1/books' || path === '/api/v1/books/batch')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      return {
        status: 400,
        statusText: 'Bad Request',
        body: {
          timestamp,
          status: 400,
          error: 'Bad Request',
          message: 'Malformed JSON request body or invalid field type',
          path,
        },
        slf4jLog: `WARN  RestExceptionHandler - Unreadable JSON payload on ${method} ${path}`,
      };
    }

    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return {
        status: 400,
        statusText: 'Bad Request',
        body: { timestamp, status: 400, error: 'Bad Request', message: 'Expected JSON object payload', path },
        slf4jLog: `WARN  RestExceptionHandler - Invalid JSON root type on ${method} ${path}`,
      };
    }

    const validateBookPayload = (item: unknown): { ok: true; book: BookItem } | { ok: false; status: number; message: string; fieldErrors?: Record<string, string> } => {
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        return { ok: false, status: 400, message: 'Expected JSON object for book entry' };
      }
      const record = item as Record<string, unknown>;
      for (const key of Object.keys(record)) {
        if (!ALLOWED_BOOK_KEYS.has(key)) {
          return { ok: false, status: 400, message: `Unknown property '${key}' is not allowed` };
        }
      }
      if (typeof record.isbn !== 'string') {
        return { ok: false, status: 400, message: "Invalid value type for field 'isbn': expected String" };
      }
      if (typeof record.title !== 'string') {
        return { ok: false, status: 400, message: "Invalid value type for field 'title': expected String" };
      }
      if (typeof record.author !== 'string') {
        return { ok: false, status: 400, message: "Invalid value type for field 'author': expected String" };
      }
      if (typeof record.publishedYear !== 'number' || !Number.isInteger(record.publishedYear)) {
        return { ok: false, status: 400, message: "Invalid value type for field 'publishedYear': expected Integer" };
      }
      if (typeof record.availableCopies !== 'number' || !Number.isInteger(record.availableCopies)) {
        return { ok: false, status: 400, message: "Invalid value type for field 'availableCopies': expected Integer" };
      }

      const fieldErrors: Record<string, string> = {};
      if (!record.isbn.trim()) fieldErrors.isbn = 'ISBN must not be blank';
      if (!record.title.trim()) fieldErrors.title = 'Title must not be blank';
      if (!record.author.trim()) fieldErrors.author = 'Author must not be blank';
      if (Object.keys(fieldErrors).length > 0) {
        return { ok: false, status: 400, message: 'Input validation failed', fieldErrors };
      }

      const isbn = record.isbn.trim();
      const title = record.title.trim();
      const author = record.author.trim();
      if (isbn.length > config.maxIsbnLength) {
        return { ok: false, status: 400, message: `ISBN exceeds maximum length of ${config.maxIsbnLength} characters` };
      }
      if (!ISBN_REGEX.test(isbn)) {
        return { ok: false, status: 400, message: 'ISBN contains invalid characters' };
      }
      if (title.length > config.maxTitleLength) {
        return { ok: false, status: 400, message: `Title exceeds maximum length of ${config.maxTitleLength} characters` };
      }
      if (author.length > config.maxAuthorLength) {
        return { ok: false, status: 400, message: `Author exceeds maximum length of ${config.maxAuthorLength} characters` };
      }
      if (record.publishedYear < 1450 || record.publishedYear > 2100) {
        return { ok: false, status: 400, message: 'Published year must be between 1450 and 2100' };
      }
      if (record.availableCopies < 0 || record.availableCopies > 10000) {
        return { ok: false, status: 400, message: 'Available copies must be between 0 and 10000' };
      }

      return {
        ok: true,
        book: {
          id: `book-${crypto.randomUUID().slice(0, 8)}`,
          isbn,
          title,
          author,
          publishedYear: record.publishedYear,
          availableCopies: record.availableCopies,
          createdAt: new Date().toISOString(),
        },
      };
    };

    if (path === '/api/v1/books') {
      const check = validateBookPayload(parsed);
      if (!check.ok) {
        return {
          status: check.status,
          statusText: 'Bad Request',
          body: {
            timestamp,
            status: check.status,
            error: 'Bad Request',
            message: check.message,
            path,
            ...(check.fieldErrors ? { fieldErrors: check.fieldErrors } : {}),
          },
          slf4jLog: `WARN  RestExceptionHandler - Validation failed on POST ${path}: ${check.message}`,
        };
      }
      if (books.some((b) => b.isbn.toLowerCase() === check.book.isbn.toLowerCase())) {
        return {
          status: 409,
          statusText: 'Conflict',
          body: {
            timestamp,
            status: 409,
            error: 'Conflict',
            message: `A book with ISBN '${check.book.isbn}' already exists`,
            path,
          },
          slf4jLog: `WARN  RestExceptionHandler - Duplicate ISBN conflict on POST ${path}`,
        };
      }
      return {
        status: 201,
        statusText: 'Created',
        body: check.book,
        updatedBooks: [...books, check.book],
        slf4jLog: `INFO  CatalogService - Catalog entry created id='${check.book.id}' isbn='${check.book.isbn}' by principal='${subject}'`,
      };
    }

    const batchObj = parsed as Record<string, unknown>;
    if (!Array.isArray(batchObj.books) || batchObj.books.length === 0) {
      return {
        status: 400,
        statusText: 'Bad Request',
        body: {
          timestamp,
          status: 400,
          error: 'Bad Request',
          message: 'Input validation failed',
          path,
          fieldErrors: { books: 'Batch books list must not be empty' },
        },
        slf4jLog: `WARN  RestExceptionHandler - Empty batch rejected on POST ${path}`,
      };
    }

    if (batchObj.books.length > config.maxBatchSize) {
      return {
        status: 400,
        statusText: 'Bad Request',
        body: {
          timestamp,
          status: 400,
          error: 'Bad Request',
          message: `Batch size ${batchObj.books.length} exceeds maximum allowed limit of ${config.maxBatchSize}`,
          path,
        },
        slf4jLog: `WARN  CatalogService - Rejected batch create of ${batchObj.books.length} items (limit ${config.maxBatchSize})`,
      };
    }

    const staged: BookItem[] = [];
    const seenIsbns = new Set<string>();
    for (let i = 0; i < batchObj.books.length; i++) {
      const check = validateBookPayload(batchObj.books[i]);
      if (!check.ok) {
        return {
          status: 400,
          statusText: 'Bad Request',
          body: { timestamp, status: 400, error: 'Bad Request', message: check.message, path },
          slf4jLog: `WARN  CatalogService - Batch item[${i}] invalid: ${check.message}`,
        };
      }
      if (seenIsbns.has(check.book.isbn.toLowerCase()) || books.some((b) => b.isbn.toLowerCase() === check.book.isbn.toLowerCase())) {
        return {
          status: 409,
          statusText: 'Conflict',
          body: { timestamp, status: 409, error: 'Conflict', message: `Duplicate ISBN '${check.book.isbn}'`, path },
          slf4jLog: `WARN  CatalogService - Duplicate ISBN in batch`,
        };
      }
      seenIsbns.add(check.book.isbn.toLowerCase());
      staged.push(check.book);
    }

    return {
      status: 201,
      statusText: 'Created',
      body: staged,
      updatedBooks: [...books, ...staged],
      slf4jLog: `INFO  CatalogService - Batch created ${staged.length} catalog entries by principal='${subject}'`,
    };
  }

  return {
    status: 404,
    statusText: 'Not Found',
    body: { timestamp, status: 404, error: 'Not Found', message: 'Endpoint not found', path },
    slf4jLog: `WARN  DispatcherServlet - No mapping for ${method} ${path}`,
  };
}
