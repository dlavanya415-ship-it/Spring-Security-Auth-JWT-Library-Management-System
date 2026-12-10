package com.library;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.library.catalog.CatalogService;
import com.library.config.SecurityProperties;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class InputValidationAndEdgeCaseTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private CatalogService catalogService;

    @Autowired
    private SecurityProperties securityProperties;

    private String librarianToken;
    private String memberToken;

    @BeforeEach
    void setUp() throws Exception {
        catalogService.resetToSeed("test-setup");
        librarianToken = obtainToken("librarian", "librarian-dev-pass");
        memberToken = obtainToken("member", "member-dev-pass");
    }

    private String obtainToken(String username, String password) throws Exception {
        String body = objectMapper.writeValueAsString(Map.of("username", username, "password", password));
        MvcResult result = mockMvc.perform(post("/api/v1/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode json = objectMapper.readTree(result.getResponse().getContentAsString());
        return json.get("accessToken").asText();
    }

    // --- Empty Catalogs, Fields, and Tokens ---

    @Test
    void emptyCatalogReturns200WithEmptyArray() throws Exception {
        mockMvc.perform(delete("/api/v1/admin/catalog")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.catalogCount", is(0)));

        mockMvc.perform(get("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(0)));
    }

    @Test
    void emptyFieldsOnTokenAndBookRequestsReturn400WithFieldErrors() throws Exception {
        mockMvc.perform(post("/api/v1/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"\",\"password\":\"   \"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status", is(400)))
                .andExpect(jsonPath("$.fieldErrors.username").exists())
                .andExpect(jsonPath("$.fieldErrors.password").exists());

        mockMvc.perform(post("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"isbn\":\"\",\"title\":\"   \",\"author\":\"\",\"publishedYear\":2024,\"availableCopies\":1}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status", is(400)))
                .andExpect(jsonPath("$.fieldErrors.isbn").exists())
                .andExpect(jsonPath("$.fieldErrors.title").exists())
                .andExpect(jsonPath("$.fieldErrors.author").exists());

        mockMvc.perform(post("/api/v1/books/batch")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"books\":[]}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status", is(400)));
    }

    @Test
    void emptyAndMalformedAuthorizationHeadersReturn401() throws Exception {
        mockMvc.perform(get("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer "))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)));

        mockMvc.perform(get("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Basic dXNlcjpwYXNz"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)));
    }

    // --- Very Large Payloads, Oversized Tokens, and Oversized Batch Items ---

    @Test
    void veryLargePayloadIsRejectedCleanlyWith413() throws Exception {
        int limit = securityProperties.getRequest().getMaxPayloadBytes();
        String giantTitle = "A".repeat(limit + 2048);
        String payload = objectMapper.writeValueAsString(Map.of(
                "isbn", "978-9999999999",
                "title", giantTitle,
                "author", "Large Author",
                "publishedYear", 2024,
                "availableCopies", 1
        ));

        mockMvc.perform(post("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isPayloadTooLarge())
                .andExpect(jsonPath("$.status", is(413)))
                .andExpect(jsonPath("$.message", containsString("exceeds maximum allowed size")));
    }

    @Test
    void oversizedFieldWithinPayloadLimitIsRejectedWith400() throws Exception {
        int maxTitle = securityProperties.getCatalog().getMaxTitleLength();
        String longTitle = "T".repeat(maxTitle + 25);
        String payload = objectMapper.writeValueAsString(Map.of(
                "isbn", "978-8888888888",
                "title", longTitle,
                "author", "Valid Author",
                "publishedYear", 2024,
                "availableCopies", 2
        ));

        mockMvc.perform(post("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status", is(400)))
                .andExpect(jsonPath("$.message", containsString("Title exceeds maximum length")));
    }

    @Test
    void oversizedJwtTokenIsRejectedWith401() throws Exception {
        int maxTokenLength = securityProperties.getJwt().getMaxTokenLength();
        String oversizedToken = librarianToken + "." + "x".repeat(maxTokenLength + 100);

        mockMvc.perform(get("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + oversizedToken))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)))
                .andExpect(jsonPath("$.message", containsString("maximum permitted length")));
    }

    @Test
    void oversizedBatchItemsExceedingMaxBatchSizeAreRejectedWith400() throws Exception {
        int maxBatch = securityProperties.getCatalog().getMaxBatchSize();
        List<Map<String, Object>> items = new ArrayList<>();
        for (int i = 0; i < maxBatch + 1; i++) {
            items.add(Map.of(
                    "isbn", "978-00000000" + i,
                    "title", "Batch Book " + i,
                    "author", "Author " + i,
                    "publishedYear", 2020,
                    "availableCopies", 2
            ));
        }

        String body = objectMapper.writeValueAsString(Map.of("books", items));
        mockMvc.perform(post("/api/v1/books/batch")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status", is(400)))
                .andExpect(jsonPath("$.message", containsString("exceeds maximum allowed limit")));
    }

    // --- Wrong-Type Fields & Tampered / Forged / Expired Tokens ---

    @Test
    void wrongTypeFieldsAndMalformedJsonReturn400WithoutCrashing() throws Exception {
        // Numeric literal where String title is expected
        mockMvc.perform(post("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"isbn\":\"978-0134494166\",\"title\":12345,\"author\":\"Robert Martin\",\"publishedYear\":2017,\"availableCopies\":2}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status", is(400)))
                .andExpect(jsonPath("$.message", containsString("title")));

        // String literal where Integer publishedYear is expected
        mockMvc.perform(post("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"isbn\":\"978-0134494166\",\"title\":\"Clean Architecture\",\"author\":\"Robert Martin\",\"publishedYear\":\"not-a-year\",\"availableCopies\":2}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status", is(400)))
                .andExpect(jsonPath("$.message", containsString("publishedYear")));

        // Unknown extra property rejected cleanly
        mockMvc.perform(post("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"isbn\":\"978-0134494166\",\"title\":\"Clean Architecture\",\"author\":\"Robert Martin\",\"publishedYear\":2017,\"availableCopies\":2,\"unexpectedFlag\":true}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status", is(400)))
                .andExpect(jsonPath("$.message", containsString("unexpectedFlag")));

        // Malformed JSON syntax
        mockMvc.perform(post("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{broken-json"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status", is(400)));
    }

    @Test
    void tamperedWrongSecretExpiredWrongIssuerDisallowedRoleAndAlgNoneTokensReturn401() throws Exception {
        // 1. Tampered signature
        String tampered = librarianToken.substring(0, librarianToken.length() - 4) + "ABCD";
        mockMvc.perform(get("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tampered))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)));

        // 2. Signed with an untrusted secret
        SecretKey rogueKey = Keys.hmacShaKeyFor("rogue-untrusted-signing-secret-key-at-least-32-bytes".getBytes(StandardCharsets.UTF_8));
        String forgedToken = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject("librarian")
                .issuer(securityProperties.getJwt().getIssuer())
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(300)))
                .claim("token_type", "access")
                .claim("family", UUID.randomUUID().toString())
                .claim("roles", List.of("ROLE_LIBRARIAN"))
                .signWith(rogueKey, Jwts.SIG.HS256)
                .compact();
        mockMvc.perform(get("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + forgedToken))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)));

        // 3. Expired token beyond clock skew
        SecretKey validKey = Keys.hmacShaKeyFor(securityProperties.getJwt().getSecret().getBytes(StandardCharsets.UTF_8));
        String expiredToken = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject("librarian")
                .issuer(securityProperties.getJwt().getIssuer())
                .issuedAt(Date.from(Instant.now().minusSeconds(600)))
                .expiration(Date.from(Instant.now().minusSeconds(120)))
                .claim("token_type", "access")
                .claim("family", UUID.randomUUID().toString())
                .claim("roles", List.of("ROLE_LIBRARIAN"))
                .signWith(validKey, Jwts.SIG.HS256)
                .compact();
        mockMvc.perform(get("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + expiredToken))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)))
                .andExpect(jsonPath("$.message", containsString("expired")));

        // 4. Wrong issuer claim
        String wrongIssuerToken = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject("librarian")
                .issuer("untrusted-external-issuer")
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(300)))
                .claim("token_type", "access")
                .claim("family", UUID.randomUUID().toString())
                .claim("roles", List.of("ROLE_LIBRARIAN"))
                .signWith(validKey, Jwts.SIG.HS256)
                .compact();
        mockMvc.perform(get("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + wrongIssuerToken))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)));

        // 5. Disallowed role claim
        String disallowedRoleToken = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject("intruder")
                .issuer(securityProperties.getJwt().getIssuer())
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(300)))
                .claim("token_type", "access")
                .claim("family", UUID.randomUUID().toString())
                .claim("roles", List.of("ROLE_SUPERADMIN"))
                .signWith(validKey, Jwts.SIG.HS256)
                .compact();
        mockMvc.perform(get("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + disallowedRoleToken))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)));

        // 6. Unsigned alg=none token
        String headerNone = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String payloadNone = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(("{\"sub\":\"librarian\",\"iss\":\"" + securityProperties.getJwt().getIssuer() + "\",\"roles\":[\"ROLE_LIBRARIAN\"]}").getBytes(StandardCharsets.UTF_8));
        String unsignedToken = headerNone + "." + payloadNone + ".";
        mockMvc.perform(get("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + unsignedToken))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)));
    }
}
