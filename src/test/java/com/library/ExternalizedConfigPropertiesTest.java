package com.library;

import com.library.config.SecurityProperties;
import com.library.security.JwtTokenProvider;
import com.library.security.TokenRevocationService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest
class ExternalizedConfigPropertiesTest {

    @Autowired
    private SecurityProperties securityProperties;

    @Autowired
    private TokenRevocationService tokenRevocationService;

    @Test
    void defaultApplicationYmlBindsAllExternalizedSecurityAndRevocationProperties() {
        assertFalse(securityProperties.getJwt().getSecret().isBlank());
        assertEquals("library-management-service", securityProperties.getJwt().getIssuer());
        assertEquals(300000L, securityProperties.getJwt().getAccessExpirationMs());
        assertEquals(604800000L, securityProperties.getJwt().getRefreshExpirationMs());
        assertEquals(4096, securityProperties.getJwt().getMaxTokenLength());
        assertTrue(securityProperties.getJwt().getAllowedRoles().containsAll(List.of("ROLE_LIBRARIAN", "ROLE_MEMBER")));
        assertTrue(securityProperties.getRevocation().isEnabled());
        assertEquals(10000, securityProperties.getRevocation().getMaxDenylistEntries());
        assertTrue(securityProperties.getRevocation().isRevokeFamilyOnReuse());
        assertEquals(50, securityProperties.getCatalog().getMaxBatchSize());
        assertEquals(65536, securityProperties.getRequest().getMaxPayloadBytes());
    }

    @Test
    void jwtTokenProviderRejectsWeakSecretUnder32Bytes() {
        SecurityProperties weakProps = new SecurityProperties();
        weakProps.getJwt().setSecret("short-secret");
        weakProps.getJwt().setIssuer("test");
        weakProps.getJwt().setAccessExpirationMs(60000);
        weakProps.getJwt().setRefreshExpirationMs(120000);
        weakProps.getJwt().setMaxTokenLength(1024);
        weakProps.getJwt().setAllowedRoles(List.of("ROLE_MEMBER"));

        assertThrows(IllegalStateException.class, () -> new JwtTokenProvider(weakProps, tokenRevocationService));
    }
}
