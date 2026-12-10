package com.library;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.library.catalog.CatalogService;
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

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecurityRoleEnforcementTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private CatalogService catalogService;

    @BeforeEach
    void resetCatalog() {
        catalogService.resetToSeed("test-setup");
    }

    private String obtainToken(String username, String password) throws Exception {
        String body = objectMapper.writeValueAsString(
                java.util.Map.of("username", username, "password", password)
        );
        MvcResult result = mockMvc.perform(post("/api/v1/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tokenType", is("Bearer")))
                .andReturn();
        JsonNode json = objectMapper.readTree(result.getResponse().getContentAsString());
        return json.get("accessToken").asText();
    }

    @Test
    void unauthenticatedRequestsReturn401Json() throws Exception {
        mockMvc.perform(get("/api/v1/books"))
                .andExpect(status().isUnauthorized())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.status", is(401)))
                .andExpect(jsonPath("$.error", is("Unauthorized")))
                .andExpect(jsonPath("$.path", is("/api/v1/books")));

        mockMvc.perform(post("/api/v1/books")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"isbn\":\"978-1111111111\",\"title\":\"Test\",\"author\":\"Author\",\"publishedYear\":2024,\"availableCopies\":1}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)));

        mockMvc.perform(delete("/api/v1/books/book-001"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)));

        mockMvc.perform(get("/api/v1/admin/audit-summary"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)));
    }

    @Test
    void memberRoleCanReadButReceives403OnWriteAndAdminEndpoints() throws Exception {
        String memberToken = obtainToken("member", "member-dev-pass");

        mockMvc.perform(get("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()", greaterThanOrEqualTo(3)));

        mockMvc.perform(get("/api/v1/books/book-001")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.isbn", is("978-0132350884")));

        mockMvc.perform(post("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"isbn\":\"978-0135957059\",\"title\":\"Pragmatic Programmer\",\"author\":\"Andrew Hunt\",\"publishedYear\":2019,\"availableCopies\":3}"))
                .andExpect(status().isForbidden())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.status", is(403)))
                .andExpect(jsonPath("$.error", is("Forbidden")))
                .andExpect(jsonPath("$.path", is("/api/v1/books")));

        mockMvc.perform(post("/api/v1/books/batch")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"books\":[{\"isbn\":\"978-0135957059\",\"title\":\"Pragmatic Programmer\",\"author\":\"Andrew Hunt\",\"publishedYear\":2019,\"availableCopies\":3}]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status", is(403)));

        mockMvc.perform(delete("/api/v1/books/book-001")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status", is(403)));

        mockMvc.perform(get("/api/v1/admin/audit-summary")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + memberToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status", is(403)));
    }

    @Test
    void librarianRoleCanReadCreateBatchDeleteAndAccessAdminEndpoints() throws Exception {
        String librarianToken = obtainToken("librarian", "librarian-dev-pass");

        mockMvc.perform(get("/api/v1/auth/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.subject", is("librarian")))
                .andExpect(jsonPath("$.roles", hasItem("ROLE_LIBRARIAN")));

        MvcResult createResult = mockMvc.perform(post("/api/v1/books")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"isbn\":\"978-0135957059\",\"title\":\"The Pragmatic Programmer\",\"author\":\"David Thomas\",\"publishedYear\":2019,\"availableCopies\":5}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.isbn", is("978-0135957059")))
                .andReturn();

        String createdId = objectMapper.readTree(createResult.getResponse().getContentAsString()).get("id").asText();

        mockMvc.perform(get("/api/v1/books/" + createdId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.title", is("The Pragmatic Programmer")));

        mockMvc.perform(get("/api/v1/admin/audit-summary")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.requestedBy", is("librarian")))
                .andExpect(jsonPath("$.catalogCount", is(4)));

        mockMvc.perform(delete("/api/v1/books/" + createdId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + librarianToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deletedId", is(createdId)));
    }

    @Test
    void invalidCredentialsOnTokenEndpointReturn401() throws Exception {
        mockMvc.perform(post("/api/v1/auth/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"librarian\",\"password\":\"wrong-password\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status", is(401)));
    }
}
