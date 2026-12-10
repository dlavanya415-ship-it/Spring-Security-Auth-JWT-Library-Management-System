import { useEffect, useMemo, useState } from 'react';
import {
  BookOpen,
  CheckCircle2,
  KeyRound,
  LogOut,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  BookItem,
  DEFAULT_CONFIG,
  INITIAL_BOOKS,
  RevocationDenylistState,
  SimulatedHttpResult,
  TokenMutationMode,
  createEmptyDenylist,
  decodeJwtForInspection,
  issueBrowserTokenPair,
  simulateSpringSecurityPipeline,
} from './securityEngine';

type ActiveTab = 'sandbox' | 'catalog' | 'config' | 'tests';
type EndpointPresetId =
  | 'list-books'
  | 'create-book'
  | 'batch-create'
  | 'delete-book'
  | 'admin-audit'
  | 'refresh-rotate'
  | 'logout-revoke'
  | 'admin-revoke'
  | 'empty-fields'
  | 'wrong-type'
  | 'oversized-batch'
  | 'oversized-payload';

interface EndpointPreset {
  id: EndpointPresetId;
  label: string;
  method: 'GET' | 'POST' | 'DELETE';
  path: string;
  body: string;
}

const STATIC_PRESETS: EndpointPreset[] = [
  {
    id: 'list-books',
    label: 'Read Catalog',
    method: 'GET',
    path: '/api/v1/books',
    body: '',
  },
  {
    id: 'create-book',
    label: 'Create Book',
    method: 'POST',
    path: '/api/v1/books',
    body: JSON.stringify(
      {
        isbn: '978-0135957059',
        title: 'The Pragmatic Programmer',
        author: 'David Thomas',
        publishedYear: 2019,
        availableCopies: 5,
      },
      null,
      2
    ),
  },
  {
    id: 'batch-create',
    label: 'Batch Import',
    method: 'POST',
    path: '/api/v1/books/batch',
    body: JSON.stringify(
      {
        books: [
          {
            isbn: '978-0321125217',
            title: 'Domain-Driven Design',
            author: 'Eric Evans',
            publishedYear: 2003,
            availableCopies: 3,
          },
          {
            isbn: '978-1492078005',
            title: 'Designing Data-Intensive Applications',
            author: 'Martin Kleppmann',
            publishedYear: 2017,
            availableCopies: 4,
          },
        ],
      },
      null,
      2
    ),
  },
  {
    id: 'delete-book',
    label: 'Delete Book',
    method: 'DELETE',
    path: '/api/v1/books/book-001',
    body: '',
  },
  {
    id: 'admin-audit',
    label: 'Admin Audit',
    method: 'GET',
    path: '/api/v1/admin/audit-summary',
    body: '',
  },
  {
    id: 'empty-fields',
    label: 'Edge: Empty Fields',
    method: 'POST',
    path: '/api/v1/books',
    body: JSON.stringify(
      {
        isbn: '',
        title: '   ',
        author: '',
        publishedYear: 2024,
        availableCopies: 1,
      },
      null,
      2
    ),
  },
  {
    id: 'wrong-type',
    label: 'Edge: Wrong Types',
    method: 'POST',
    path: '/api/v1/books',
    body: JSON.stringify(
      {
        isbn: '978-0134494166',
        title: 12345,
        author: 'Robert Martin',
        publishedYear: 'not-an-integer',
        availableCopies: 2,
      },
      null,
      2
    ),
  },
  {
    id: 'oversized-batch',
    label: 'Edge: Oversized Batch',
    method: 'POST',
    path: '/api/v1/books/batch',
    body: JSON.stringify(
      {
        books: Array.from({ length: 55 }, (_, i) => ({
          isbn: `978-0000000${String(i).padStart(3, '0')}`,
          title: `Batch Book ${i + 1}`,
          author: 'Automated Author',
          publishedYear: 2024,
          availableCopies: 1,
        })),
      },
      null,
      2
    ),
  },
  {
    id: 'oversized-payload',
    label: 'Edge: 70KB Payload',
    method: 'POST',
    path: '/api/v1/books',
    body: JSON.stringify(
      {
        isbn: '978-9999999999',
        title: 'A'.repeat(70000),
        author: 'Oversized Payload Test',
        publishedYear: 2024,
        availableCopies: 1,
      },
      null,
      2
    ),
  },
];

interface MockMvcSpec {
  suite: string;
  testName: string;
  category: string;
  expectedStatus: string;
  assertion: string;
}

const MOCK_MVC_SPECS: MockMvcSpec[] = [
  {
    suite: 'EndToEndIntegrationTest',
    testName: 'fullStackCatalogLifecycleAcrossHttpJwtRbacServiceAndDatabase',
    category: 'E2E Persistence',
    expectedStatus: '401 / 403 / 201 / 200',
    assertion: 'Exercises RANDOM_PORT HTTP, security headers, RBAC, parameterized JPA search, and SQL persistence',
  },
  {
    suite: 'EndToEndIntegrationTest',
    testName: 'atomicBatchTransactionRollsBackCompletelyOnConflict',
    category: 'E2E Persistence',
    expectedStatus: '409 Conflict (Rollback)',
    assertion: 'Verifies @Transactional rolls back partial batch inserts on duplicate ISBN conflict',
  },
  {
    suite: 'EndToEndIntegrationTest',
    testName: 'refreshRotationReuseDetectionAndLogoutPersistDenylistRows',
    category: 'E2E Persistence',
    expectedStatus: '200 -> 401 (Persisted)',
    assertion: 'Verifies REVOKED_FAMILY and REVOKED_JTI commit to revoked_tokens even when 401 is thrown',
  },
  {
    suite: 'EndToEndIntegrationTest',
    testName: 'persistenceBoundaryEdgeCasesEmptySqlInjectionOversizedAndWrongType',
    category: 'E2E Hardening',
    expectedStatus: '200 / 400 / 413',
    assertion: 'Verifies parameterized SQLi safety, oversized ?search=/id 400, 413 payload, and wrong-type fields',
  },
  {
    suite: 'SecurityRoleEnforcementTest',
    testName: 'unauthenticatedRequestsReturn401Json',
    category: 'Role Enforcement',
    expectedStatus: '401 Unauthorized',
    assertion: 'GET/POST/DELETE books and admin endpoints emit structured JSON 401 without token',
  },
  {
    suite: 'SecurityRoleEnforcementTest',
    testName: 'memberRoleCanReadButReceives403OnWriteAndAdminEndpoints',
    category: 'Role Enforcement',
    expectedStatus: '200 OK / 403 Forbidden',
    assertion: 'ROLE_MEMBER reads catalog cleanly and receives 403 JSON on create, batch, delete, admin',
  },
  {
    suite: 'SecurityRoleEnforcementTest',
    testName: 'librarianRoleCanReadCreateBatchDeleteAndAccessAdminEndpoints',
    category: 'Role Enforcement',
    expectedStatus: '201 Created / 200 OK',
    assertion: 'ROLE_LIBRARIAN creates, reads, audits, and deletes catalog entries',
  },
  {
    suite: 'TokenLifecycleAndRevocationTest',
    testName: 'refreshRotatesTokenPairAndDetectsReuseToRevokeEntireFamily',
    category: 'Rotation & Reuse',
    expectedStatus: '200 OK -> 401 Unauthorized',
    assertion: 'Single-use refresh rotates tokens; replaying rotated refresh revokes the entire family',
  },
  {
    suite: 'TokenLifecycleAndRevocationTest',
    testName: 'tokenTypeIsolationBlocksRefreshTokenOnProtectedApiAndAccessTokenOnRefreshEndpoint',
    category: 'Token Isolation',
    expectedStatus: '401 Unauthorized',
    assertion: 'Rejects refresh tokens on Bearer routes and access tokens on /api/v1/auth/refresh',
  },
  {
    suite: 'TokenLifecycleAndRevocationTest',
    testName: 'logoutRevokesBothAccessAndRefreshTokensViaDenylist',
    category: 'Revocation Denylist',
    expectedStatus: '200 OK -> 401 Unauthorized',
    assertion: 'Logout adds active access jti and refresh family to denylist immediately',
  },
  {
    suite: 'TokenLifecycleAndRevocationTest',
    testName: 'librarianCanRevokeCompromisedTokenWhileMemberReceives403',
    category: 'Compromise Revocation',
    expectedStatus: '403 / 200 -> 401',
    assertion: 'Librarian revokes compromised token via /api/v1/admin/tokens/revoke; member gets 403',
  },
  {
    suite: 'TokenLifecycleAndRevocationTest',
    testName: 'refreshAndRevokeEndpointsHandleEmptyOversizedAndWrongTypeInputsCleanly',
    category: 'Lifecycle Edge Cases',
    expectedStatus: '400 / 413 / 401',
    assertion: 'Covers blank refreshToken, wrong-type fields, oversized tokens, 413 payloads, expired refresh',
  },
  {
    suite: 'InputValidationAndEdgeCaseTest',
    testName: 'emptyCatalogReturns200WithEmptyArray',
    category: 'Empty State',
    expectedStatus: '200 OK',
    assertion: 'Clearing catalog returns [] cleanly on GET /api/v1/books',
  },
  {
    suite: 'InputValidationAndEdgeCaseTest',
    testName: 'wrongTypeFieldsAndMalformedJsonReturn400WithoutCrashing',
    category: 'Type & Malformed',
    expectedStatus: '400 Bad Request',
    assertion: 'JacksonStrictTypeConfig rejects integer-for-string, string-for-integer, and unknown fields',
  },
  {
    suite: 'InputValidationAndEdgeCaseTest',
    testName: 'tamperedWrongSecretExpiredWrongIssuerDisallowedRoleAndAlgNoneTokensReturn401',
    category: 'Token Integrity',
    expectedStatus: '401 Unauthorized',
    assertion: 'Rejects tampered signatures, rogue keys, expired tokens, wrong iss, disallowed roles, alg=none',
  },
  {
    suite: 'ExternalizedConfigPropertiesTest',
    testName: 'defaultApplicationYmlBindsAllExternalizedSecurityAndRevocationProperties',
    category: 'Configuration',
    expectedStatus: 'JUnit Pass',
    assertion: 'Verifies @ConfigurationProperties binding for TTLs, revocation, and secret strength guard',
  },
];

const EXTERNALIZED_CONFIG_ROWS = [
  { key: 'spring.datasource.url', env: 'DB_URL', value: 'jdbc:h2:mem:library_security_db (PostgreSQL mode)', scope: 'BookRepository / JPA' },
  { key: 'spring.jpa.hibernate.ddl-auto', env: 'JPA_DDL_AUTO', value: 'update', scope: 'Hibernate Schema' },
  { key: 'library.security.jwt.secret', env: 'JWT_SECRET', value: 'Externalized 256-bit+ HS256 secret', scope: 'JwtTokenProvider' },
  { key: 'library.security.jwt.issuer', env: 'JWT_ISSUER', value: 'library-management-service', scope: 'JwtTokenProvider' },
  { key: 'library.security.jwt.access-expiration-ms', env: 'JWT_ACCESS_EXPIRATION_MS', value: '300000 ms (5 min)', scope: 'JwtTokenProvider' },
  { key: 'library.security.jwt.refresh-expiration-ms', env: 'JWT_REFRESH_EXPIRATION_MS', value: '604800000 ms (7 days)', scope: 'JwtTokenProvider' },
  { key: 'library.security.jwt.max-token-length', env: 'JWT_MAX_TOKEN_LENGTH', value: '4096 chars', scope: 'JwtAuthenticationFilter' },
  { key: 'library.security.revocation.enabled', env: 'JWT_REVOCATION_ENABLED', value: 'true (JPA persisted)', scope: 'TokenRevocationService' },
  { key: 'library.security.revocation.max-denylist-entries', env: 'JWT_REVOCATION_MAX_ENTRIES', value: '10000 entries', scope: 'TokenRevocationService' },
  { key: 'library.security.revocation.revoke-family-on-reuse', env: 'JWT_REVOKE_FAMILY_ON_REUSE', value: 'true', scope: 'TokenRevocationService' },
  { key: 'library.security.rbac.read-roles', env: 'RBAC_READ_ROLES', value: 'ROLE_LIBRARIAN, ROLE_MEMBER', scope: 'SecurityFilterChain' },
  { key: 'library.security.rbac.write-roles', env: 'RBAC_WRITE_ROLES', value: 'ROLE_LIBRARIAN', scope: 'SecurityFilterChain' },
  { key: 'library.security.rbac.admin-roles', env: 'RBAC_ADMIN_ROLES', value: 'ROLE_LIBRARIAN', scope: 'SecurityFilterChain' },
  { key: 'library.security.request.max-payload-bytes', env: 'MAX_PAYLOAD_BYTES', value: '65536 bytes (64 KB)', scope: 'RequestSizeLimitFilter' },
  { key: 'library.security.catalog.max-batch-size', env: 'CATALOG_MAX_BATCH_SIZE', value: '50 items', scope: 'CatalogService' },
  { key: 'library.security.catalog.max-search-length', env: 'CATALOG_MAX_SEARCH_LENGTH', value: '100 chars', scope: 'CatalogService' },
  { key: 'logging.level.com.library.security', env: 'LOG_LEVEL_SECURITY', value: 'INFO', scope: 'SLF4J / Logback' },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('sandbox');
  const [books, setBooks] = useState<BookItem[]>(INITIAL_BOOKS);
  const [denylist, setDenylist] = useState<RevocationDenylistState>(() => createEmptyDenylist());
  const [catalogSearch, setCatalogSearch] = useState('');

  // Token issuer state
  const [selectedPrincipal, setSelectedPrincipal] = useState<'librarian' | 'member' | 'anonymous'>('librarian');
  const [mutationMode, setMutationMode] = useState<TokenMutationMode>('valid');
  const [accessToken, setAccessToken] = useState('');
  const [refreshToken, setRefreshToken] = useState('');
  const [familyId, setFamilyId] = useState('');
  const [tokenVersion, setTokenVersion] = useState(0);

  // Request builder state
  const [selectedPresetId, setSelectedPresetId] = useState<EndpointPresetId>('create-book');
  const [reqMethod, setReqMethod] = useState<'GET' | 'POST' | 'DELETE'>('POST');
  const [reqPath, setReqPath] = useState('/api/v1/books');
  const [reqBody, setReqBody] = useState(STATIC_PRESETS[1].body);
  const [response, setResponse] = useState<SimulatedHttpResult | null>(null);
  const [auditLogs, setAuditLogs] = useState<string[]>([]);
  const [testFilter, setTestFilter] = useState('');

  useEffect(() => {
    let cancelled = false;
    async function issuePair() {
      if (selectedPrincipal === 'anonymous') {
        if (!cancelled) {
          setAccessToken('');
          setRefreshToken('');
          setFamilyId('');
        }
        return;
      }
      const roles = selectedPrincipal === 'librarian' ? ['ROLE_LIBRARIAN'] : ['ROLE_MEMBER'];
      const pair = await issueBrowserTokenPair(selectedPrincipal, roles, mutationMode, DEFAULT_CONFIG);
      if (!cancelled) {
        setAccessToken(pair.accessToken);
        setRefreshToken(pair.refreshToken);
        setFamilyId(pair.familyId);
      }
    }
    void issuePair();
    return () => {
      cancelled = true;
    };
  }, [selectedPrincipal, mutationMode, tokenVersion]);

  const decodedJwt = useMemo(() => decodeJwtForInspection(accessToken), [accessToken]);

  const filteredBooks = useMemo(() => {
    const q = catalogSearch.trim().toLowerCase();
    if (!q) return books;
    return books.filter(
      (b) =>
        b.title.toLowerCase().includes(q) ||
        b.author.toLowerCase().includes(q) ||
        b.isbn.toLowerCase().includes(q)
    );
  }, [books, catalogSearch]);

  const filteredTests = useMemo(() => {
    const q = testFilter.trim().toLowerCase();
    if (!q) return MOCK_MVC_SPECS;
    return MOCK_MVC_SPECS.filter(
      (t) =>
        t.suite.toLowerCase().includes(q) ||
        t.testName.toLowerCase().includes(q) ||
        t.category.toLowerCase().includes(q) ||
        t.expectedStatus.toLowerCase().includes(q)
    );
  }, [testFilter]);

  function applyPreset(preset: EndpointPreset) {
    setSelectedPresetId(preset.id);
    setReqMethod(preset.method);
    setReqPath(preset.path);
    setReqBody(preset.body);
  }

  function selectDynamicLifecyclePreset(id: 'refresh-rotate' | 'logout-revoke' | 'admin-revoke') {
    setSelectedPresetId(id);
    setReqMethod('POST');
    if (id === 'refresh-rotate') {
      setReqPath('/api/v1/auth/refresh');
      setReqBody(JSON.stringify({ refreshToken }, null, 2));
    } else if (id === 'logout-revoke') {
      setReqPath('/api/v1/auth/logout');
      setReqBody(JSON.stringify({ refreshToken }, null, 2));
    } else {
      setReqPath('/api/v1/admin/tokens/revoke');
      setReqBody(JSON.stringify({ token: accessToken, reason: 'compromised-session' }, null, 2));
    }
  }

  async function executeRequest(override?: { method: 'GET' | 'POST' | 'DELETE'; path: string; body: string }) {
    const method = override ? override.method : reqMethod;
    const path = override ? override.path : reqPath;
    const rawBody = override ? override.body : reqBody;
    const authHeader = accessToken ? `Bearer ${accessToken}` : '';
    const result = await simulateSpringSecurityPipeline({
      method,
      path,
      authHeader,
      rawBody,
      books,
      denylist,
      config: DEFAULT_CONFIG,
    });
    setResponse(result);
    if (result.updatedBooks) {
      setBooks(result.updatedBooks);
    }
    if (result.updatedDenylist) {
      setDenylist(result.updatedDenylist);
    }
    setAuditLogs((prev) => [`${new Date().toISOString().slice(11, 19)} ${result.slf4jLog}`, ...prev.slice(0, 14)]);
  }

  async function handleQuickRotate() {
    const body = JSON.stringify({ refreshToken }, null, 2);
    setSelectedPresetId('refresh-rotate');
    setReqMethod('POST');
    setReqPath('/api/v1/auth/refresh');
    setReqBody(body);
    const result = await simulateSpringSecurityPipeline({
      method: 'POST',
      path: '/api/v1/auth/refresh',
      authHeader: '',
      rawBody: body,
      books,
      denylist,
      config: DEFAULT_CONFIG,
    });
    setResponse(result);
    if (result.updatedDenylist) {
      setDenylist(result.updatedDenylist);
    }
    if (result.rotatedPair) {
      setAccessToken(result.rotatedPair.accessToken);
      setRefreshToken(result.rotatedPair.refreshToken);
      setFamilyId(result.rotatedPair.familyId);
    }
    setAuditLogs((prev) => [`${new Date().toISOString().slice(11, 19)} ${result.slf4jLog}`, ...prev.slice(0, 14)]);
  }

  async function handleQuickLogout() {
    const body = JSON.stringify({ refreshToken }, null, 2);
    setSelectedPresetId('logout-revoke');
    setReqMethod('POST');
    setReqPath('/api/v1/auth/logout');
    setReqBody(body);
    await executeRequest({ method: 'POST', path: '/api/v1/auth/logout', body });
  }

  function handleResetSession() {
    setBooks(INITIAL_BOOKS);
    setDenylist(createEmptyDenylist());
    setTokenVersion((v) => v + 1);
    setAuditLogs((prev) => [
      `${new Date().toISOString().slice(11, 19)} INFO  SecurityConsole - Reset catalog, denylist, and fresh token pair`,
      ...prev.slice(0, 14),
    ]);
  }

  function handleClearCatalog() {
    setBooks([]);
    setAuditLogs((prev) => [
      `${new Date().toISOString().slice(11, 19)} INFO  CatalogService - Catalog cleared (0 entries)`,
      ...prev.slice(0, 14),
    ]);
  }

  const statusTone = (code: number) => {
    if (code >= 200 && code < 300) return 'text-emerald-700 bg-emerald-50 border-emerald-200';
    if (code === 401 || code === 403) return 'text-red-700 bg-red-50 border-red-200';
    return 'text-amber-800 bg-amber-50 border-amber-200';
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      {/* Three-zone Top Bar Contract */}
      <header className="sticky top-0 z-20 bg-white border-b border-slate-200">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <button
            type="button"
            onClick={() => setActiveTab('sandbox')}
            className="text-base font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Library Security Console
          </button>

          <nav className="flex items-center gap-6 overflow-x-auto">
            {(
              [
                ['sandbox', 'RBAC Sandbox'],
                ['catalog', 'Book Catalog'],
                ['config', 'Externalized Config'],
                ['tests', 'MockMvc Suite'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setActiveTab(id)}
                className={`py-2 text-sm font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  activeTab === id
                    ? 'border-blue-700 text-slate-900'
                    : 'border-transparent text-slate-600 hover:text-slate-900'
                }`}
              >
                {label}
              </button>
            ))}
          </nav>

          <button
            type="button"
            onClick={handleResetSession}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RotateCcw className="w-4 h-4" />
            <span>Reset Session</span>
          </button>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-6 py-8">
        {/* Compact Architecture Overview Strip */}
        <section className="mb-8 flex flex-col md:flex-row md:items-end justify-between gap-4 pb-6 border-b border-slate-200">
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-slate-900">
              Stateless JWT, Refresh Rotation &amp; Denylist Control
            </h1>
            <p className="mt-1 text-sm text-slate-600 max-w-3xl">
              Simulates short-lived access tokens (<span className="font-mono text-slate-800">5m TTL</span>), single-use
              refresh rotation with family reuse detection, and explicit logout/compromise revocation in{' '}
              <span className="font-mono text-slate-800">TokenRevocationService</span>.
            </p>
          </div>
          <div className="flex items-center gap-3 text-xs text-slate-600 font-mono tabular-nums whitespace-nowrap shrink-0">
            <span>Revoked JTIs: {denylist.revokedJtis.size}</span>
            <span aria-hidden="true">·</span>
            <span>Revoked Families: {denylist.revokedFamilies.size}</span>
            <span aria-hidden="true">·</span>
            <span>Catalog: {books.length} books</span>
          </div>
        </section>

        {activeTab === 'sandbox' && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            {/* Left Column: Token Issuer, Rotation & JWT Inspector */}
            <section className="lg:col-span-5 bg-white border border-slate-200 rounded-lg p-6 space-y-5">
              <div className="flex items-center justify-between gap-4">
                <div className="flex items-center gap-2">
                  <KeyRound className="w-4 h-4 text-blue-700" />
                  <h2 className="text-base font-semibold text-slate-900">1. Token Pair &amp; Lifecycle</h2>
                </div>
                <span className="text-xs font-mono text-slate-500 tabular-nums">
                  {accessToken.length} / {DEFAULT_CONFIG.maxTokenLength} chars
                </span>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-600 mb-2">Authenticated Subject</label>
                <div className="grid grid-cols-3 gap-2">
                  {(
                    [
                      ['librarian', 'Librarian'],
                      ['member', 'Member'],
                      ['anonymous', 'No Token'],
                    ] as const
                  ).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      onClick={() => setSelectedPrincipal(id)}
                      className={`px-3 py-2 text-xs font-medium rounded-md border transition-colors whitespace-nowrap cursor-pointer ${
                        selectedPrincipal === id
                          ? 'bg-slate-900 text-white border-slate-900'
                          : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <p className="mt-2 text-xs text-slate-500">
                  {selectedPrincipal === 'librarian' &&
                    'ROLE_LIBRARIAN · Full read, write, batch, admin audit & compromise revocation'}
                  {selectedPrincipal === 'member' && 'ROLE_MEMBER · Read-only catalog access + logout/refresh'}
                  {selectedPrincipal === 'anonymous' &&
                    'No Authorization header · Protected endpoints return 401 JSON'}
                </p>
              </div>

              {selectedPrincipal !== 'anonymous' && (
                <>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={handleQuickRotate}
                      className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-800 bg-slate-100 border border-slate-200 rounded-md hover:bg-slate-200 transition-colors whitespace-nowrap cursor-pointer"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      <span>Rotate Refresh Token</span>
                    </button>
                    <button
                      type="button"
                      onClick={handleQuickLogout}
                      className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium text-red-700 bg-red-50 border border-red-200 rounded-md hover:bg-red-100 transition-colors whitespace-nowrap cursor-pointer"
                    >
                      <LogOut className="w-3.5 h-3.5" />
                      <span>Logout &amp; Revoke</span>
                    </button>
                  </div>

                  <div>
                    <label className="block text-xs font-medium text-slate-600 mb-2">
                      Token Integrity &amp; Fault Injection
                    </label>
                    <div className="grid grid-cols-2 gap-2">
                      {(
                        [
                          ['valid', 'Valid HS256'],
                          ['tampered-signature', 'Tampered Signature'],
                          ['expired', 'Expired (exp)'],
                          ['wrong-issuer', 'Wrong Issuer'],
                          ['disallowed-role', 'Disallowed Role'],
                          ['alg-none', 'Unsigned alg=none'],
                          ['oversized', 'Oversized (>4096)'],
                        ] as const
                      ).map(([mode, label]) => (
                        <button
                          key={mode}
                          type="button"
                          onClick={() => setMutationMode(mode)}
                          className={`px-3 py-1.5 text-xs font-medium rounded-md border text-left transition-colors whitespace-nowrap truncate cursor-pointer ${
                            mutationMode === mode
                              ? 'bg-blue-50 text-blue-800 border-blue-300'
                              : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
                          }`}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>
                </>
              )}

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <span className="text-xs font-medium text-slate-600">Access Token (Bearer · 5m TTL)</span>
                  <span className="text-xs font-mono text-slate-500">
                    family: {familyId ? familyId.slice(0, 8) : 'none'}
                  </span>
                </div>
                <textarea
                  value={accessToken}
                  onChange={(e) => setAccessToken(e.target.value)}
                  rows={3}
                  placeholder="No Authorization header will be sent"
                  className="w-full font-mono text-xs bg-slate-50 border border-slate-200 rounded-md p-3 text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>

              {selectedPrincipal !== 'anonymous' && (
                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <span className="text-xs font-medium text-slate-600">Refresh Token (7d TTL · Single-Use)</span>
                    <button
                      type="button"
                      onClick={() => setAccessToken(refreshToken)}
                      className="text-xs text-blue-700 hover:underline cursor-pointer whitespace-nowrap"
                    >
                      Test as Bearer (Expect 401)
                    </button>
                  </div>
                  <textarea
                    value={refreshToken}
                    onChange={(e) => setRefreshToken(e.target.value)}
                    rows={2}
                    className="w-full font-mono text-xs bg-slate-50 border border-slate-200 rounded-md p-2.5 text-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
              )}

              {decodedJwt.payload && (
                <div className="pt-4 border-t border-slate-200 space-y-2">
                  <div className="text-xs font-medium text-slate-600">Decoded Access Token Claims</div>
                  <pre className="text-xs font-mono bg-slate-900 text-slate-100 rounded-md p-3 overflow-x-auto leading-relaxed">
                    {JSON.stringify(
                      {
                        header: decodedJwt.header,
                        payload: decodedJwt.payload,
                      },
                      null,
                      2
                    )}
                  </pre>
                </div>
              )}
            </section>

            {/* Right Column: Endpoint Runner & Response */}
            <section className="lg:col-span-7 space-y-6">
              <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
                <div className="flex items-center justify-between gap-4">
                  <div className="flex items-center gap-2">
                    <ShieldCheck className="w-4 h-4 text-blue-700" />
                    <h2 className="text-base font-semibold text-slate-900">2. Endpoint &amp; Edge-Case Runner</h2>
                  </div>
                  <button
                    type="button"
                    onClick={() => void executeRequest()}
                    className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Play className="w-4 h-4" />
                    <span>Send Request</span>
                  </button>
                </div>

                <div>
                  <div className="text-xs font-medium text-slate-600 mb-2">Scenario Presets</div>
                  <div className="flex flex-wrap gap-2">
                    {STATIC_PRESETS.map((preset) => (
                      <button
                        key={preset.id}
                        type="button"
                        onClick={() => applyPreset(preset)}
                        className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap cursor-pointer ${
                          selectedPresetId === preset.id
                            ? 'bg-slate-900 text-white border-slate-900'
                            : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
                        }`}
                      >
                        {preset.label}
                      </button>
                    ))}
                    <button
                      type="button"
                      onClick={() => selectDynamicLifecyclePreset('refresh-rotate')}
                      className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap cursor-pointer ${
                        selectedPresetId === 'refresh-rotate'
                          ? 'bg-slate-900 text-white border-slate-900'
                          : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
                      }`}
                    >
                      Refresh Rotation
                    </button>
                    <button
                      type="button"
                      onClick={() => selectDynamicLifecyclePreset('logout-revoke')}
                      className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap cursor-pointer ${
                        selectedPresetId === 'logout-revoke'
                          ? 'bg-slate-900 text-white border-slate-900'
                          : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
                      }`}
                    >
                      Logout Revoke
                    </button>
                    <button
                      type="button"
                      onClick={() => selectDynamicLifecyclePreset('admin-revoke')}
                      className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap cursor-pointer ${
                        selectedPresetId === 'admin-revoke'
                          ? 'bg-slate-900 text-white border-slate-900'
                          : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
                      }`}
                    >
                      Admin Compromise Revoke
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
                  <div>
                    <label className="block text-xs font-medium text-slate-600 mb-1">Method</label>
                    <select
                      value={reqMethod}
                      onChange={(e) => setReqMethod(e.target.value as 'GET' | 'POST' | 'DELETE')}
                      className="w-full h-10 px-3 text-sm font-mono bg-white border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                    >
                      <option value="GET">GET</option>
                      <option value="POST">POST</option>
                      <option value="DELETE">DELETE</option>
                    </select>
                  </div>
                  <div className="sm:col-span-3">
                    <label className="block text-xs font-medium text-slate-600 mb-1">Request Path</label>
                    <input
                      type="text"
                      value={reqPath}
                      onChange={(e) => setReqPath(e.target.value)}
                      className="w-full h-10 px-3 text-sm font-mono bg-white border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>
                </div>

                {reqMethod === 'POST' && (
                  <div>
                    <div className="flex items-center justify-between mb-1">
                      <label className="text-xs font-medium text-slate-600">JSON Request Body</label>
                      <span className="text-xs font-mono text-slate-500 tabular-nums">
                        {new TextEncoder().encode(reqBody).length} bytes
                      </span>
                    </div>
                    <textarea
                      value={reqBody}
                      onChange={(e) => setReqBody(e.target.value)}
                      rows={7}
                      className="w-full font-mono text-xs bg-slate-50 border border-slate-200 rounded-md p-3 text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>
                )}
              </div>

              {/* HTTP Response & SLF4J Audit Output */}
              <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
                <div className="flex items-center justify-between gap-4">
                  <h3 className="text-base font-semibold text-slate-900">HTTP Response &amp; SLF4J Event</h3>
                  {response && (
                    <span
                      className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-mono font-semibold border rounded ${statusTone(
                        response.status
                      )}`}
                    >
                      {response.status >= 200 && response.status < 300 ? (
                        <CheckCircle2 className="w-3.5 h-3.5" />
                      ) : (
                        <ShieldAlert className="w-3.5 h-3.5" />
                      )}
                      {response.status} {response.statusText}
                    </span>
                  )}
                </div>

                {response ? (
                  <>
                    <div className="text-xs font-mono bg-slate-100 border border-slate-200 rounded-md px-3 py-2 text-slate-700 overflow-x-auto">
                      {response.slf4jLog}
                    </div>
                    <pre className="text-xs font-mono bg-slate-900 text-slate-100 rounded-md p-4 overflow-x-auto max-h-80 leading-relaxed">
                      {JSON.stringify(response.body, null, 2)}
                    </pre>
                  </>
                ) : (
                  <p className="text-sm text-slate-500 py-4">
                    Issue or rotate a token pair, test logout/revocation or edge-case payloads, and click Send Request to inspect the Spring Security filter response.
                  </p>
                )}

                {auditLogs.length > 0 && (
                  <div className="pt-4 border-t border-slate-200">
                    <div className="text-xs font-medium text-slate-600 mb-2">Recent Security Log Stream</div>
                    <div className="space-y-1 max-h-36 overflow-y-auto">
                      {auditLogs.map((entry, idx) => (
                        <div key={idx} className="text-xs font-mono text-slate-600 truncate">
                          {entry}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </section>
          </div>
        )}

        {activeTab === 'catalog' && (
          <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div className="flex items-center gap-2">
                <BookOpen className="w-4 h-4 text-blue-700" />
                <h2 className="text-base font-semibold text-slate-900">Library Catalog Store</h2>
                <span className="text-xs text-slate-500 font-mono tabular-nums">· {books.length} items</span>
              </div>
              <div className="flex items-center gap-3">
                <div className="relative">
                  <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={catalogSearch}
                    onChange={(e) => setCatalogSearch(e.target.value)}
                    placeholder="Filter title, author, ISBN..."
                    className="h-9 pl-9 pr-3 text-sm bg-white border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
                <button
                  type="button"
                  onClick={handleClearCatalog}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 whitespace-nowrap cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Clear Catalog</span>
                </button>
              </div>
            </div>

            {filteredBooks.length === 0 ? (
              <div className="py-12 text-center border border-dashed border-slate-200 rounded-md space-y-3">
                <p className="text-sm font-medium text-slate-800">
                  {books.length === 0 ? 'The catalog is currently empty' : 'No books match your filter'}
                </p>
                <p className="text-xs text-slate-500">
                  GET /api/v1/books returns HTTP 200 with [] cleanly when no entries exist.
                </p>
                <button
                  type="button"
                  onClick={() => {
                    setCatalogSearch('');
                    setBooks(INITIAL_BOOKS);
                  }}
                  className="px-4 py-2 text-xs font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 cursor-pointer"
                >
                  Restore Default Books
                </button>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                      <th className="py-2.5 pr-4">ID</th>
                      <th className="py-2.5 pr-4">ISBN</th>
                      <th className="py-2.5 pr-4">Title</th>
                      <th className="py-2.5 pr-4">Author</th>
                      <th className="py-2.5 pr-4 text-right">Year</th>
                      <th className="py-2.5 text-right">Copies</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 text-sm">
                    {filteredBooks.map((book) => (
                      <tr key={book.id} className="hover:bg-slate-50">
                        <td className="py-2.5 pr-4 font-mono text-xs text-slate-500">{book.id}</td>
                        <td className="py-2.5 pr-4 font-mono text-xs text-slate-700">{book.isbn}</td>
                        <td className="py-2.5 pr-4 font-medium text-slate-900">{book.title}</td>
                        <td className="py-2.5 pr-4 text-slate-600">{book.author}</td>
                        <td className="py-2.5 pr-4 text-right font-mono tabular-nums text-slate-700">
                          {book.publishedYear}
                        </td>
                        <td className="py-2.5 text-right font-mono tabular-nums text-slate-700">
                          {book.availableCopies}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}

        {activeTab === 'config' && (
          <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Externalized Configuration Contract
              </h2>
              <p className="text-sm text-slate-600 mt-1">
                Access/refresh TTLs, revocation denylist limits, RBAC role mappings, and SLF4J log levels bound from{' '}
                <span className="font-mono text-slate-800">src/main/resources/application.yml</span> via{' '}
                <span className="font-mono text-slate-800">@ConfigurationProperties</span>.
              </p>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                    <th className="py-2.5 pr-4">Property Key</th>
                    <th className="py-2.5 pr-4">Env Variable</th>
                    <th className="py-2.5 pr-4">Default / Policy</th>
                    <th className="py-2.5">Enforcing Component</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-sm">
                  {EXTERNALIZED_CONFIG_ROWS.map((row) => (
                    <tr key={row.key} className="hover:bg-slate-50">
                      <td className="py-2.5 pr-4 font-mono text-xs text-slate-900">{row.key}</td>
                      <td className="py-2.5 pr-4 font-mono text-xs text-blue-700">{row.env}</td>
                      <td className="py-2.5 pr-4 font-mono text-xs text-slate-700">{row.value}</td>
                      <td className="py-2.5 text-xs text-slate-600">{row.scope}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {activeTab === 'tests' && (
          <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
              <div>
                <h2 className="text-base font-semibold text-slate-900">Automated MockMvc &amp; CI Test Matrix</h2>
                <p className="text-xs text-slate-600 mt-0.5">
                  Executed automatically via <span className="font-mono">mvn -B clean test</span> in{' '}
                  <span className="font-mono">.github/workflows/jwt-security-ci.yml</span>.
                </p>
              </div>
              <div className="relative">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={testFilter}
                  onChange={(e) => setTestFilter(e.target.value)}
                  placeholder="Filter test cases..."
                  className="h-9 pl-9 pr-3 text-sm bg-white border border-slate-200 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 text-xs font-medium text-slate-500">
                    <th className="py-2.5 pr-4">Test Class &amp; Method</th>
                    <th className="py-2.5 pr-4">Category</th>
                    <th className="py-2.5 pr-4">Expected Outcome</th>
                    <th className="py-2.5">Verified Behavior</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-sm">
                  {filteredTests.map((spec) => (
                    <tr key={spec.testName} className="hover:bg-slate-50">
                      <td className="py-2.5 pr-4">
                        <div className="font-mono text-xs text-slate-900">{spec.testName}</div>
                        <div className="text-xs text-slate-500">{spec.suite}</div>
                      </td>
                      <td className="py-2.5 pr-4 text-xs text-slate-700 whitespace-nowrap">{spec.category}</td>
                      <td className="py-2.5 pr-4 font-mono text-xs text-slate-800 whitespace-nowrap">
                        {spec.expectedStatus}
                      </td>
                      <td className="py-2.5 text-xs text-slate-600">{spec.assertion}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </main>
    </div>
  );
}
