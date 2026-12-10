package com.library.catalog;

import com.library.auth.AuthService;
import com.library.auth.RevokeTokenRequest;
import com.library.config.SecurityProperties;
import com.library.security.TokenRevocationService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/admin")
public class AdminController {

    private final CatalogService catalogService;
    private final SecurityProperties securityProperties;
    private final TokenRevocationService tokenRevocationService;
    private final AuthService authService;

    public AdminController(
            CatalogService catalogService,
            SecurityProperties securityProperties,
            TokenRevocationService tokenRevocationService,
            AuthService authService
    ) {
        this.catalogService = catalogService;
        this.securityProperties = securityProperties;
        this.tokenRevocationService = tokenRevocationService;
        this.authService = authService;
    }

    @GetMapping("/audit-summary")
    public ResponseEntity<Map<String, Object>> auditSummary(Authentication authentication) {
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("requestedBy", authentication.getName());
        summary.put("catalogCount", catalogService.count());
        summary.put("issuer", securityProperties.getJwt().getIssuer());
        summary.put("accessExpirationMs", securityProperties.getJwt().getAccessExpirationMs());
        summary.put("refreshExpirationMs", securityProperties.getJwt().getRefreshExpirationMs());
        summary.put("revocationEnabled", securityProperties.getRevocation().isEnabled());
        summary.put("revokedTokenCount", tokenRevocationService.getRevokedTokenCount());
        summary.put("revokedFamilyCount", tokenRevocationService.getRevokedFamilyCount());
        summary.put("allowedRoles", securityProperties.getJwt().getAllowedRoles());
        summary.put("maxTokenLength", securityProperties.getJwt().getMaxTokenLength());
        summary.put("maxPayloadBytes", securityProperties.getRequest().getMaxPayloadBytes());
        summary.put("maxBatchSize", securityProperties.getCatalog().getMaxBatchSize());
        return ResponseEntity.ok(summary);
    }

    @PostMapping("/tokens/revoke")
    public ResponseEntity<Map<String, Object>> revokeCompromisedToken(
            @RequestBody(required = false) RevokeTokenRequest request,
            Authentication authentication
    ) {
        return ResponseEntity.ok(authService.revokeCompromised(request, authentication.getName()));
    }

    @PostMapping("/catalog/reset")
    public ResponseEntity<Map<String, Object>> resetCatalog(Authentication authentication) {
        catalogService.resetToSeed(authentication.getName());
        return ResponseEntity.ok(Map.of(
                "message", "Catalog reset to default entries",
                "catalogCount", catalogService.count()
        ));
    }

    @DeleteMapping("/catalog")
    public ResponseEntity<Map<String, Object>> clearCatalog(Authentication authentication) {
        catalogService.clearCatalog(authentication.getName());
        return ResponseEntity.ok(Map.of(
                "message", "Catalog cleared",
                "catalogCount", catalogService.count()
        ));
    }
}
