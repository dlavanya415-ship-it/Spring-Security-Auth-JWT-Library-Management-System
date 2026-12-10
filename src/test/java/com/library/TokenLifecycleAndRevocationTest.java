package com.library;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.library.config.SecurityProperties;
import com.library.security.TokenRevocationService;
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
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.lessThan;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class TokenLifecycleAndRevocationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private SecurityProperties securityProperties;

    @Autowired
    private TokenRevocationService tokenRevocationService;

    @BeforeEach
    void clearRevocationState() {
        tokenRevocationService.clearAll();
    }

    private JsonNode issueTokenPair(String username, String password) throws Exception {
        String body = objectMapper.writeValueAsString(Map.of("username", username, "password", password));
        MvcResult result = mockMvc.perform(post("/api/v1/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tokenType", is("Bearer")))
                .andExpect(jsonPath("$.accessExpiresInMs", lessThan(securityProperties.getJwt().getRefreshExpirationMs())))
                .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsString());
    }

    @Test
    void refreshRotatesTokenPairAndDetectsReuseToRevokeEntireFamily() throws Exception {
        JsonNode initial = issueTokenPair("member", "member-dev-pass");
        String initialAccess = initial.get("accessToken").asText();
        String initialRefresh = initial.get("refreshToken").asText();
        String familyId = initial.get("familyId").asText();

        // Initial access token works for read endpoint
        mockMvc.perform(get("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + initialAccess))
                .andExpect(status().isOk());

        // Rotate refresh token
        MvcResult refreshResult = mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", initialRefresh))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.familyId", is(familyId)))
                .andExpect(jsonPath("$.accessToken", not(initialAccess)))
                .andExpect(jsonPath("$.refreshToken", not(initialRefresh)))
                .andReturn();

        JsonNode rotated = objectMapper.readTree(refreshResult.getResponse().getContentAsString());
        String rotatedAccess = rotated.get("accessToken").asText();
        String rotatedRefresh = rotated.get("refreshToken").asText();

        // Rotated access token is accepted
        mockMvc.perform(get("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + rotatedAccess))
                .andExpect(status().isOk());

        // Reusing already-rotated refresh token triggers family revocation (401)
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", initialRefresh))))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)))
                .andExpect(jsonPath("$.message", containsString("family revoked")));

        // Subsequent use of rotated child refresh token and access token in compromised family is blocked (401)
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", rotatedRefresh))))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)));

        mockMvc.perform(get("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + rotatedAccess))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)));
    }

    @Test
    void tokenTypeIsolationBlocksRefreshTokenOnProtectedApiAndAccessTokenOnRefreshEndpoint() throws Exception {
        JsonNode pair = issueTokenPair("librarian", "librarian-dev-pass");
        String accessToken = pair.get("accessToken").asText();
        String refreshToken = pair.get("refreshToken").asText();

        mockMvc.perform(get("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + refreshToken))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)));

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", accessToken))))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)));
    }

    @Test
    void logoutRevokesBothAccessAndRefreshTokensViaDenylist() throws Exception {
        JsonNode pair = issueTokenPair("member", "member-dev-pass");
        String accessToken = pair.get("accessToken").asText();
        String refreshToken = pair.get("refreshToken").asText();

        mockMvc.perform(post("/api/v1/auth/logout")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", refreshToken))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message", is("Session tokens revoked")));

        // Revoked access token is immediately rejected
        mockMvc.perform(get("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)))
                .andExpect(jsonPath("$.message", containsString("revoked")));

        // Revoked refresh token cannot be rotated
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", refreshToken))))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)));
    }

    @Test
    void librarianCanRevokeCompromisedTokenWhileMemberReceives403() throws Exception {
        JsonNode librarianPair = issueTokenPair("librarian", "librarian-dev-pass");
        JsonNode memberPair = issueTokenPair("member", "member-dev-pass");

        String librarianAccess = librarianPair.get("accessToken").asText();
        String memberAccess = memberPair.get("accessToken").asText();

        // Member cannot invoke admin revocation endpoint
        mockMvc.perform(post("/api/v1/admin/tokens/revoke")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberAccess)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("token", memberAccess))))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status", is(403)));

        // Librarian revokes compromised member token
        mockMvc.perform(post("/api/v1/admin/tokens/revoke")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianAccess)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "token", memberAccess,
                                "reason", "compromised-device"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message", is("Token revocation recorded")));

        // Compromised member access token now receives 401
        mockMvc.perform(get("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberAccess))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)));
    }

    @Test
    void refreshAndRevokeEndpointsHandleEmptyOversizedAndWrongTypeInputsCleanly() throws Exception {
        JsonNode librarianPair = issueTokenPair("librarian", "librarian-dev-pass");
        String librarianAccess = librarianPair.get("accessToken").asText();

        // Empty / blank refresh token -> 400
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"   \"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status", is(400)))
                .andExpect(jsonPath("$.fieldErrors.refreshToken").exists());

        // Wrong-type refreshToken -> 400
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":12345}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status", is(400)))
                .andExpect(jsonPath("$.message", containsString("refreshToken")));

        // Oversized refresh token (> maxTokenLength, within maxPayloadBytes) -> 400
        int maxTokenLen = securityProperties.getJwt().getMaxTokenLength();
        String oversizedRefresh = "r".repeat(maxTokenLen + 64);
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", oversizedRefresh))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status", is(400)))
                .andExpect(jsonPath("$.message", containsString("maximum permitted length")));

        // Very large payload on /refresh (> maxPayloadBytes) -> 413
        int maxPayload = securityProperties.getRequest().getMaxPayloadBytes();
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", "x".repeat(maxPayload + 512)))))
                .andExpect(status().isPayloadTooLarge())
                .andExpect(jsonPath("$.status", is(413)));

        // Empty revocation body and wrong-type jti -> 400
        mockMvc.perform(post("/api/v1/admin/tokens/revoke")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianAccess)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status", is(400)));

        mockMvc.perform(post("/api/v1/admin/tokens/revoke")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianAccess)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"jti\":99999}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status", is(400)))
                .andExpect(jsonPath("$.message", containsString("jti")));

        // Expired refresh token -> 401
        SecretKey key = Keys.hmacShaKeyFor(securityProperties.getJwt().getSecret().getBytes(StandardCharsets.UTF_8));
        String expiredRefresh = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject("member")
                .issuer(securityProperties.getJwt().getIssuer())
                .issuedAt(Date.from(Instant.now().minusSeconds(600)))
                .expiration(Date.from(Instant.now().minusSeconds(120)))
                .claim("token_type", "refresh")
                .claim("family", UUID.randomUUID().toString())
                .claim("roles", List.of("ROLE_MEMBER"))
                .signWith(key, Jwts.SIG.HS256)
                .compact();

        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("refreshToken", expiredRefresh))))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)))
                .andExpect(jsonPath("$.message", containsString("expired")));
    }
}
