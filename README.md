# Library Management System — Spring Security, JWT & End-to-End Hardening

Production-grade stateless JWT authentication, short-lived access tokens with refresh-token rotation, persisted revocation denylist enforcement, role-based access control (RBAC), Spring Data JPA persistence boundaries, strict upfront input validation, externalized configuration, and full-stack `MockMvc` + `RANDOM_PORT` integration testing for a Library Management System built with **Spring Boot 3.4**, **Spring Security 6**, **Spring Data JPA**, **Java 21**, and **JJWT 0.12.6**.

---

## Security & Architecture Design Notes

### 1. Stateless Filter Pipeline & Security Headers
Requests pass through a deterministic stateless security pipeline with session creation disabled (`SessionCreationPolicy.STATELESS`) and CSRF disabled for Bearer-token API traffic:

1. **`RequestSizeLimitFilter`** — Inspects `Content-Length` and caps incoming request streams to `library.security.request.max-payload-bytes` (`MAX_PAYLOAD_BYTES`) before JSON parsing, returning `413 Payload Too Large` JSON on oversized payloads.
2. **`JwtAuthenticationFilter`** — Enforces `Bearer <token>` header formatting, rejects empty/blank tokens and tokens exceeding `library.security.jwt.max-token-length` (`JWT_MAX_TOKEN_LENGTH`) *before* cryptographic verification, and populates `SecurityContextHolder` on success.
3. **`JwtTokenProvider`** — Signs and verifies HS256 JWTs (`JWS`) using a 256-bit+ key, validating signature, issuer (`iss`), expiration (`exp`) with configurable clock skew, `jti`, `family`, `token_type` (`access` vs `refresh`), non-blank `sub`, and strict membership of every `roles` claim against `library.security.jwt.allowed-roles`.
4. **Hardened HTTP Response Headers (`SecurityConfig`)** — Enforces `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` on API responses.
5. **Short-Lived Access Tokens & Refresh-Token Rotation (`AuthService` + `TokenRevocationService`)**:
   - `POST /api/v1/auth/token` issues a short-lived `accessToken` (`JWT_ACCESS_EXPIRATION_MS`, default 5 minutes) and a longer-lived `refreshToken` (`JWT_REFRESH_EXPIRATION_MS`, default 7 days) linked by a shared `familyId`.
   - `token_type` isolation guarantees refresh tokens cannot access `/api/v1/books/**` or `/api/v1/admin/**`, and access tokens cannot be exchanged at `/api/v1/auth/refresh`.
   - `POST /api/v1/auth/refresh` performs **single-use refresh-token rotation** and persists consumed JTIs in `revoked_tokens`.
   - **Reuse / Compromise Detection**: if a previously rotated refresh token is replayed, `TokenRevocationService` commits a `REVOKED_FAMILY` record (`@Transactional(noRollbackFor = InvalidJwtTokenException.class)`) so both child refresh tokens and active access tokens in that family are permanently blocked across the persistence boundary while returning `401 Unauthorized`.
6. **JPA Persistence Boundaries (`BookRepository` + `RevokedTokenRepository`)**:
   - **Parameterized Queries**: `BookRepository` uses Spring Data JPA and named-parameter JPQL (`:query`) to eliminate SQL injection on `?search=` lookups, paired with upfront length caps (`CATALOG_MAX_SEARCH_LENGTH`, `CATALOG_MAX_ID_LENGTH`).
   - **Transactional Batch Integrity**: `CatalogService.createBatch` runs in a single `@Transactional` boundary so any validation or duplicate ISBN conflict rolls back the entire batch cleanly; `BookEntity` includes `@Version` optimistic locking and a unique ISBN constraint.
   - **Persisted Revocation Denylist**: `RevokedTokenEntity` persists `REVOKED_JTI`, `ROTATED_REFRESH`, and `REVOKED_FAMILY` entries in `revoked_tokens` with automatic expired-entry pruning.
7. **`SecurityFilterChain` RBAC Rules** — Authority lists are bound from `SecurityProperties.RbacProperties`:
   - `POST /api/v1/auth/token`, `POST /api/v1/auth/refresh`: Public
   - `POST /api/v1/auth/logout`, `GET /api/v1/auth/me`: Authenticated
   - `GET /api/v1/books/**`: `RBAC_READ_ROLES` (`ROLE_LIBRARIAN`, `ROLE_MEMBER`)
   - `POST /api/v1/books/**`, `DELETE /api/v1/books/**`: `RBAC_WRITE_ROLES` (`ROLE_LIBRARIAN`)
   - `/api/v1/admin/**`: `RBAC_ADMIN_ROLES` (`ROLE_LIBRARIAN`)
8. **Structured JSON Errors & Strict Type Validation** — `JsonAuthenticationEntryPoint` (`401`), `JsonAccessDeniedHandler` (`403`), and `RestExceptionHandler` (`400`, `404`, `409`, `413`, `500`) emit uniform JSON errors without leaking SQL or stack traces, while `JacksonStrictTypeConfig` blocks implicit type coercion.

---

## Externalized Environment Configuration

All secrets, database settings, issuers, access/refresh TTLs, revocation denylist settings, size caps, allowed roles, catalog bounds, and log levels are externalized in `src/main/resources/application.yml` via `${ENV_VAR:default}` and bound to `@Validated` `@ConfigurationProperties` (`SecurityProperties`).

| Environment Variable | Default (Dev Only) | Description |
| :--- | :--- | :--- |
| `SERVER_PORT` | `8080` | HTTP server port |
| `DB_URL` | `jdbc:h2:mem:library_security_db;DB_CLOSE_DELAY=-1;MODE=PostgreSQL` | JDBC connection URL (H2 PostgreSQL mode or external Postgres) |
| `DB_DRIVER` | `org.h2.Driver` | JDBC driver class |
| `DB_USERNAME` / `DB_PASSWORD` | `sa` / *(empty)* | Database credentials |
| `JPA_DDL_AUTO` | `update` | Hibernate schema strategy |
| `JWT_SECRET` | `dev-only-override-...` | HS256 signing key (**must be >= 32 bytes**; set a strong random secret in production) |
| `JWT_ISSUER` | `library-management-service` | Expected `iss` claim enforced during verification |
| `JWT_ACCESS_EXPIRATION_MS` | `300000` | Short-lived access token lifetime in ms (5 minutes) |
| `JWT_REFRESH_EXPIRATION_MS` | `604800000` | Refresh token lifetime in ms (7 days) |
| `JWT_CLOCK_SKEW_SECONDS` | `30` | Allowed clock drift for `exp`/`nbf` validation |
| `JWT_MAX_TOKEN_LENGTH` | `4096` | Maximum permitted Bearer/refresh token length before rejection |
| `JWT_ALLOWED_ROLES` | `ROLE_LIBRARIAN,ROLE_MEMBER` | Comma-separated allowlist of valid JWT role claims |
| `JWT_REVOCATION_ENABLED` | `true` | Enables explicit denylist & refresh rotation checks |
| `JWT_REVOCATION_MAX_ENTRIES` | `10000` | Maximum entries retained in the denylist table |
| `JWT_REVOCATION_CLEANUP_INTERVAL_MS` | `60000` | Interval for pruning expired denylist entries |
| `JWT_REVOKE_FAMILY_ON_REUSE` | `true` | Revoke entire token family when a rotated refresh token is replayed |
| `RBAC_READ_ROLES` / `RBAC_WRITE_ROLES` / `RBAC_ADMIN_ROLES` | `ROLE_LIBRARIAN,ROLE_MEMBER` / `ROLE_LIBRARIAN` | Role authorities mapped in `SecurityFilterChain` |
| `MAX_PAYLOAD_BYTES` | `65536` | Maximum HTTP request body size before `413` rejection |
| `CATALOG_MAX_BATCH_SIZE` | `50` | Maximum items allowed in `POST /api/v1/books/batch` |
| `CATALOG_MAX_SEARCH_LENGTH` / `CATALOG_MAX_ID_LENGTH` | `100` / `64` | Upfront query and path ID bounds before database lookups |
| `LIBRARIAN_USERNAME` / `LIBRARIAN_PASSWORD` | `librarian` / `librarian-dev-pass` | Seeded librarian credentials (hashed with BCrypt at startup) |
| `MEMBER_USERNAME` / `MEMBER_PASSWORD` | `member` / `member-dev-pass` | Seeded member credentials (hashed with BCrypt at startup) |
| `LOG_LEVEL_SECURITY` / `LOG_LEVEL_SQL` | `INFO` / `WARN` | SLF4J log levels for `com.library.security` and Hibernate SQL |

---

## Prerequisites

- **Java 21** (Temurin / OpenJDK 21+)
- **Maven 3.9+**

---

## Running Automated Tests (`mvn test`)

Execute the full unit, `MockMvc`, and `RANDOM_PORT` end-to-end integration test suite:

```bash
mvn test
```

Or run the clean CI command used by `.github/workflows/jwt-security-ci.yml`:

```bash
mvn -B clean test
```

### What the Test Suite Covers
- **End-to-End Integration (`EndToEndIntegrationTest`)**: Full `RANDOM_PORT` HTTP pipeline across JWT auth, RBAC middleware, `@Transactional` service layer, and JPA/SQL persistence (`BookRepository`, `RevokedTokenRepository`), including security header assertions, atomic batch rollback on conflict, persisted family revocation on reuse, SQL injection safety in `?search=`, empty catalog DB (`200 []`), oversized payload (`413`), oversized search/ID (`400`), and wrong-type JSON fields (`400`).
- **Role Enforcement (`SecurityRoleEnforcementTest`)**: Unauthenticated `401`, `ROLE_MEMBER` read `200` and write/admin `403`, `ROLE_LIBRARIAN` create `201`, read `200`, delete `200`, admin `200`.
- **Token Rotation & Revocation (`TokenLifecycleAndRevocationTest`)**: Short-lived access + refresh issuance, single-use refresh rotation, replay/reuse detection revoking the entire token family (`401`), `token_type` isolation, `POST /api/v1/auth/logout` denylist enforcement, librarian-only `POST /api/v1/admin/tokens/revoke`, plus empty, oversized (`413`/`400`), wrong-type (`400`), and expired (`401`) edge cases.
- **Input Validation & Edge Cases (`InputValidationAndEdgeCaseTest`)**: Empty catalog `[]`, empty fields/batches/tokens, oversized payloads (`413`), oversized tokens (`401`), oversized batch items (`400`), wrong-type JSON fields (`400`), unknown properties (`400`), malformed JSON (`400`), tampered signatures, wrong signing keys, expired tokens, wrong issuers, disallowed roles, and `alg=none` tokens (`401`).
- **Configuration Binding (`ExternalizedConfigPropertiesTest`)**: Verifies `application.yml` binding for access/refresh TTLs, revocation settings, and secret-length startup guard.

---

## Running the Service (`mvn spring-boot:run`)

Export a strong signing secret and start the application:

```bash
export JWT_SECRET="replace-with-a-32-plus-byte-cryptographically-random-secret-key"
export JWT_ACCESS_EXPIRATION_MS=300000
export JWT_REFRESH_EXPIRATION_MS=604800000
export LIBRARIAN_PASSWORD="strong-librarian-password"
export MEMBER_PASSWORD="strong-member-password"

mvn spring-boot:run
```

### Example API Workflow (Issue, Persist, Rotate, Revoke, Logout)

```bash
# 1. Issue short-lived access token + refresh token
LOGIN=$(curl -s -X POST http://localhost:8080/api/v1/auth/token \
  -H "Content-Type: application/json" \
  -d '{"username":"librarian","password":"strong-librarian-password"}')

ACCESS_TOKEN=$(echo "$LOGIN" | jq -r .accessToken)
REFRESH_TOKEN=$(echo "$LOGIN" | jq -r .refreshToken)

# 2. Persist a book (ROLE_LIBRARIAN -> 201 Created)
curl -i -X POST http://localhost:8080/api/v1/books \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"isbn":"978-0135957059","title":"The Pragmatic Programmer","author":"David Thomas","publishedYear":2019,"availableCopies":5}'

# 3. Rotate refresh token to obtain a fresh access + refresh pair
ROTATED=$(curl -s -X POST http://localhost:8080/api/v1/auth/refresh \
  -H "Content-Type: application/json" \
  -d "{\"refreshToken\":\"$REFRESH_TOKEN\"}")

NEW_ACCESS=$(echo "$ROTATED" | jq -r .accessToken)
NEW_REFRESH=$(echo "$ROTATED" | jq -r .refreshToken)

# 4. Log out and persist access + refresh family revocation
curl -i -X POST http://localhost:8080/api/v1/auth/logout \
  -H "Authorization: Bearer $NEW_ACCESS" \
  -H "Content-Type: application/json" \
  -d "{\"refreshToken\":\"$NEW_REFRESH\"}"

# 5. Subsequent call with revoked access token returns 401 Unauthorized
curl -i http://localhost:8080/api/v1/books \
  -H "Authorization: Bearer $NEW_ACCESS"
```
