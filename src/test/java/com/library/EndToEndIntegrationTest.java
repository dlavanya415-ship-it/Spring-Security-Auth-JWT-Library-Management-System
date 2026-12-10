package com.library;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.library.catalog.BookEntity;
import com.library.catalog.BookRepository;
import com.library.catalog.CatalogService;
import com.library.config.SecurityProperties;
import com.library.security.RevokedTokenEntity;
import com.library.security.RevokedTokenRepository;
import com.library.security.TokenRevocationService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.web.client.RestClient;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
class EndToEndIntegrationTest {

    @LocalServerPort
    private int port;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private BookRepository bookRepository;

    @Autowired
    private RevokedTokenRepository revokedTokenRepository;

    @Autowired
    private CatalogService catalogService;

    @Autowired
    private TokenRevocationService tokenRevocationService;

    @Autowired
    private SecurityProperties securityProperties;

    private RestClient restClient;

    @BeforeEach
    void setUp() {
        restClient = RestClient.builder()
                .baseUrl("http://localhost:" + port)
                .requestFactory(new JdkClientHttpRequestFactory())
                .build();
        catalogService.resetToSeed("e2e-setup");
        tokenRevocationService.clearAll();
    }

    private ResponseEntity<String> exchange(HttpMethod method, String path, String bearerToken, String jsonBody) {
        RestClient.RequestBodySpec spec = restClient.method(method).uri(path);
        if (bearerToken != null) {
            spec.header(HttpHeaders.AUTHORIZATION, "Bearer " + bearerToken);
        }
        if (jsonBody != null) {
            spec.contentType(MediaType.APPLICATION_JSON).body(jsonBody);
        }
        return spec.retrieve()
                .onStatus(HttpStatusCode::isError, (req, res) -> {})
                .toEntity(String.class);
    }

    private JsonNode login(String username, String password) throws Exception {
        String body = objectMapper.writeValueAsString(Map.of("username", username, "password", password));
        ResponseEntity<String> response = exchange(HttpMethod.POST, "/api/v1/auth/token", null, body);
        assertEquals(HttpStatus.OK, response.getStatusCode());
        return objectMapper.readTree(response.getBody());
    }

    @Test
    void fullStackCatalogLifecycleAcrossHttpJwtRbacServiceAndDatabase() throws Exception {
        // 1. Unauthenticated request returns 401 JSON with hardened security headers
        ResponseEntity<String> unauth = exchange(HttpMethod.GET, "/api/v1/books", null, null);
        assertEquals(HttpStatus.UNAUTHORIZED, unauth.getStatusCode());
        assertEquals("DENY", unauth.getHeaders().getFirst("X-Frame-Options"));
        assertEquals("nosniff", unauth.getHeaders().getFirst("X-Content-Type-Options"));
        assertEquals("no-referrer", unauth.getHeaders().getFirst("Referrer-Policy"));
        assertTrue(String.valueOf(unauth.getHeaders().getFirst("Cache-Control")).contains("no-store"));
        assertTrue(String.valueOf(unauth.getHeaders().getFirst("Content-Security-Policy")).contains("default-src 'none'"));

        JsonNode librarianTokens = login("librarian", "librarian-dev-pass");
        JsonNode memberTokens = login("member", "member-dev-pass");
        String librarianAccess = librarianTokens.get("accessToken").asText();
        String memberAccess = memberTokens.get("accessToken").asText();

        long countBefore = bookRepository.count();

        // 2. Member blocked by RBAC middleware from creating a book (403, zero DB writes)
        String createPayload = objectMapper.writeValueAsString(Map.of(
                "isbn", "978-0321125217",
                "title", "Domain-Driven Design",
                "author", "Eric Evans",
                "publishedYear", 2003,
                "availableCopies", 3
        ));
        ResponseEntity<String> forbidden = exchange(HttpMethod.POST, "/api/v1/books", memberAccess, createPayload);
        assertEquals(HttpStatus.FORBIDDEN, forbidden.getStatusCode());
        assertEquals(countBefore, bookRepository.count());

        // 3. Librarian creates book -> persisted in JPA books table
        ResponseEntity<String> created = exchange(HttpMethod.POST, "/api/v1/books", librarianAccess, createPayload);
        assertEquals(HttpStatus.CREATED, created.getStatusCode());
        String createdId = objectMapper.readTree(created.getBody()).get("id").asText();

        Optional<BookEntity> persisted = bookRepository.findById(createdId);
        assertTrue(persisted.isPresent());
        assertEquals("Domain-Driven Design", persisted.get().getTitle());

        // 4. Member queries persisted book via parameterized search
        ResponseEntity<String> searchResult = exchange(HttpMethod.GET, "/api/v1/books?search=Domain-Driven", memberAccess, null);
        assertEquals(HttpStatus.OK, searchResult.getStatusCode());
        JsonNode searchArray = objectMapper.readTree(searchResult.getBody());
        assertEquals(1, searchArray.size());
        assertEquals(createdId, searchArray.get(0).get("id").asText());

        // 5. Librarian deletes book -> removed from JPA books table
        ResponseEntity<String> deleted = exchange(HttpMethod.DELETE, "/api/v1/books/" + createdId, librarianAccess, null);
        assertEquals(HttpStatus.OK, deleted.getStatusCode());
        assertFalse(bookRepository.existsById(createdId));
    }

    @Test
    void atomicBatchTransactionRollsBackCompletelyOnConflict() throws Exception {
        String librarianAccess = login("librarian", "librarian-dev-pass").get("accessToken").asText();
        long initialCount = bookRepository.count();

        // Batch includes two new ISBNs plus one duplicate seeded ISBN (978-0132350884)
        String batchPayload = objectMapper.writeValueAsString(Map.of(
                "books", List.of(
                        Map.of("isbn", "978-1111111111", "title", "Transactional Book 1", "author", "Author A", "publishedYear", 2022, "availableCopies", 2),
                        Map.of("isbn", "978-2222222222", "title", "Transactional Book 2", "author", "Author B", "publishedYear", 2023, "availableCopies", 3),
                        Map.of("isbn", "978-0132350884", "title", "Duplicate Clean Code", "author", "Robert Martin", "publishedYear", 2008, "availableCopies", 1)
                )
        ));

        ResponseEntity<String> response = exchange(HttpMethod.POST, "/api/v1/books/batch", librarianAccess, batchPayload);
        assertEquals(HttpStatus.CONFLICT, response.getStatusCode());

        // Entire transaction rolled back: neither of the two new ISBNs was committed
        assertEquals(initialCount, bookRepository.count());
        assertFalse(bookRepository.existsByIsbnIgnoreCase("978-1111111111"));
        assertFalse(bookRepository.existsByIsbnIgnoreCase("978-2222222222"));
    }

    @Test
    void refreshRotationReuseDetectionAndLogoutPersistDenylistRows() throws Exception {
        JsonNode initial = login("librarian", "librarian-dev-pass");
        String initialRefresh = initial.get("refreshToken").asText();
        String familyId = initial.get("familyId").asText();

        // Rotate refresh token
        ResponseEntity<String> rotatedRes = exchange(
                HttpMethod.POST,
                "/api/v1/auth/refresh",
                null,
                objectMapper.writeValueAsString(Map.of("refreshToken", initialRefresh))
        );
        assertEquals(HttpStatus.OK, rotatedRes.getStatusCode());
        JsonNode rotated = objectMapper.readTree(rotatedRes.getBody());
        String rotatedAccess = rotated.get("accessToken").asText();
        String rotatedRefresh = rotated.get("refreshToken").asText();

        // Replay initial refresh token -> 401 AND family revocation committed to revoked_tokens table
        ResponseEntity<String> reuseRes = exchange(
                HttpMethod.POST,
                "/api/v1/auth/refresh",
                null,
                objectMapper.writeValueAsString(Map.of("refreshToken", initialRefresh))
        );
        assertEquals(HttpStatus.UNAUTHORIZED, reuseRes.getStatusCode());

        Optional<RevokedTokenEntity> revokedFamily = revokedTokenRepository.findById("family:" + familyId);
        assertTrue(revokedFamily.isPresent());
        assertEquals(RevokedTokenEntity.EntryType.REVOKED_FAMILY, revokedFamily.get().getEntryType());

        // Rotated child access and refresh tokens are now blocked by persisted denylist
        assertEquals(HttpStatus.UNAUTHORIZED, exchange(HttpMethod.GET, "/api/v1/books", rotatedAccess, null).getStatusCode());
        assertEquals(
                HttpStatus.UNAUTHORIZED,
                exchange(HttpMethod.POST, "/api/v1/auth/refresh", null,
                        objectMapper.writeValueAsString(Map.of("refreshToken", rotatedRefresh))).getStatusCode()
        );

        // Fresh member login + logout persists REVOKED_JTI and REVOKED_FAMILY
        JsonNode memberPair = login("member", "member-dev-pass");
        String memberAccess = memberPair.get("accessToken").asText();
        String memberRefresh = memberPair.get("refreshToken").asText();
        String memberFamily = memberPair.get("familyId").asText();

        ResponseEntity<String> logoutRes = exchange(
                HttpMethod.POST,
                "/api/v1/auth/logout",
                memberAccess,
                objectMapper.writeValueAsString(Map.of("refreshToken", memberRefresh))
        );
        assertEquals(HttpStatus.OK, logoutRes.getStatusCode());
        assertTrue(revokedTokenRepository.existsById("family:" + memberFamily));
        assertEquals(HttpStatus.UNAUTHORIZED, exchange(HttpMethod.GET, "/api/v1/books", memberAccess, null).getStatusCode());
    }

    @Test
    void persistenceBoundaryEdgeCasesEmptySqlInjectionOversizedAndWrongType() throws Exception {
        String librarianAccess = login("librarian", "librarian-dev-pass").get("accessToken").asText();
        long seededCount = bookRepository.count();

        // SQL injection string in search parameter is safely parameterized
        ResponseEntity<String> sqliSearch = exchange(
                HttpMethod.GET,
                "/api/v1/books?search=%27%20OR%20%271%27%3D%271",
                librarianAccess,
                null
        );
        assertEquals(HttpStatus.OK, sqliSearch.getStatusCode());
        assertEquals(0, objectMapper.readTree(sqliSearch.getBody()).size());
        assertEquals(seededCount, bookRepository.count());

        // Oversized search query rejected upfront (400)
        int maxSearch = securityProperties.getCatalog().getMaxSearchLength();
        ResponseEntity<String> oversizedSearch = exchange(
                HttpMethod.GET,
                "/api/v1/books?search=" + "q".repeat(maxSearch + 20),
                librarianAccess,
                null
        );
        assertEquals(HttpStatus.BAD_REQUEST, oversizedSearch.getStatusCode());

        // Oversized path ID rejected upfront (400)
        int maxIdLen = securityProperties.getCatalog().getMaxIdLength();
        ResponseEntity<String> oversizedId = exchange(
                HttpMethod.GET,
                "/api/v1/books/" + "id".repeat((maxIdLen / 2) + 10),
                librarianAccess,
                null
        );
        assertEquals(HttpStatus.BAD_REQUEST, oversizedId.getStatusCode());

        // Empty catalog DB returns 200 []
        ResponseEntity<String> cleared = exchange(HttpMethod.DELETE, "/api/v1/admin/catalog", librarianAccess, null);
        assertEquals(HttpStatus.OK, cleared.getStatusCode());
        assertEquals(0, bookRepository.count());

        ResponseEntity<String> emptyList = exchange(HttpMethod.GET, "/api/v1/books", librarianAccess, null);
        assertEquals(HttpStatus.OK, emptyList.getStatusCode());
        assertEquals(0, objectMapper.readTree(emptyList.getBody()).size());

        // Very large payload over real HTTP returns 413 Payload Too Large
        int maxPayload = securityProperties.getRequest().getMaxPayloadBytes();
        String giantPayload = objectMapper.writeValueAsString(Map.of(
                "isbn", "978-9999999999",
                "title", "X".repeat(maxPayload + 1024),
                "author", "Large Payload",
                "publishedYear", 2024,
                "availableCopies", 1
        ));
        ResponseEntity<String> tooLarge = exchange(HttpMethod.POST, "/api/v1/books", librarianAccess, giantPayload);
        assertEquals(HttpStatus.PAYLOAD_TOO_LARGE, tooLarge.getStatusCode());

        // Wrong-type field over real HTTP returns 400 Bad Request
        ResponseEntity<String> wrongType = exchange(
                HttpMethod.POST,
                "/api/v1/books",
                librarianAccess,
                "{\"isbn\":\"978-0134494166\",\"title\":999,\"author\":\"Robert Martin\",\"publishedYear\":\"bad\",\"availableCopies\":2}"
        );
        assertEquals(HttpStatus.BAD_REQUEST, wrongType.getStatusCode());
        assertNotNull(wrongType.getBody());
        assertTrue(wrongType.getBody().contains("400"));
    }
}
