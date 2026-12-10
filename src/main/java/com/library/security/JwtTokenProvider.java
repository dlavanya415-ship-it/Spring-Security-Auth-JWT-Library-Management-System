package com.library.security;

import com.library.config.SecurityProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

@Component
public class JwtTokenProvider {

    private static final Logger log = LoggerFactory.getLogger(JwtTokenProvider.class);
    private static final int MIN_HMAC_KEY_BYTES = 32;
    private static final String ROLES_CLAIM = "roles";
    private static final String TOKEN_TYPE_CLAIM = "token_type";
    private static final String FAMILY_CLAIM = "family";
    public static final String TOKEN_TYPE_ACCESS = "access";
    public static final String TOKEN_TYPE_REFRESH = "refresh";

    private final SecurityProperties.JwtProperties jwtProperties;
    private final TokenRevocationService tokenRevocationService;
    private final SecretKey signingKey;
    private final Set<String> allowedRoles;

    public JwtTokenProvider(SecurityProperties securityProperties, TokenRevocationService tokenRevocationService) {
        this.jwtProperties = securityProperties.getJwt();
        this.tokenRevocationService = tokenRevocationService;
        byte[] secretBytes = this.jwtProperties.getSecret().getBytes(StandardCharsets.UTF_8);
        if (secretBytes.length < MIN_HMAC_KEY_BYTES) {
            throw new IllegalStateException(
                    "JWT signing secret must be at least " + MIN_HMAC_KEY_BYTES + " bytes (256 bits) for HS256"
            );
        }
        this.signingKey = Keys.hmacShaKeyFor(secretBytes);
        this.allowedRoles = new HashSet<>(this.jwtProperties.getAllowedRoles());
        log.info("Initialized JwtTokenProvider with issuer='{}', accessExpirationMs={}, refreshExpirationMs={}, maxTokenLength={}, allowedRoles={}",
                this.jwtProperties.getIssuer(),
                this.jwtProperties.getAccessExpirationMs(),
                this.jwtProperties.getRefreshExpirationMs(),
                this.jwtProperties.getMaxTokenLength(),
                this.allowedRoles);
    }

    public TokenPair generateTokenPair(String username, List<String> roles) {
        String familyId = UUID.randomUUID().toString();
        return generateTokenPair(username, roles, familyId);
    }

    public TokenPair generateTokenPair(String username, List<String> roles, String familyId) {
        validateIssueInputs(username, roles);
        if (familyId == null || familyId.isBlank()) {
            throw new IllegalArgumentException("Token familyId must not be blank");
        }

        Instant now = Instant.now();
        Instant accessExpiry = now.plusMillis(jwtProperties.getAccessExpirationMs());
        Instant refreshExpiry = now.plusMillis(jwtProperties.getRefreshExpirationMs());

        String accessToken = buildToken(username, roles, TOKEN_TYPE_ACCESS, familyId, now, accessExpiry);
        String refreshToken = buildToken(username, roles, TOKEN_TYPE_REFRESH, familyId, now, refreshExpiry);

        log.info("Issued access+refresh token pair for subject='{}' family='{}' roles={}",
                username, familyId, roles);
        return new TokenPair(
                accessToken,
                refreshToken,
                jwtProperties.getAccessExpirationMs(),
                jwtProperties.getRefreshExpirationMs(),
                familyId
        );
    }

    public String generateToken(String username, List<String> roles) {
        return generateTokenPair(username, roles).accessToken();
    }

    public Authentication validateAndAuthenticate(String token) {
        ParsedToken parsed = parseAndVerify(token, TOKEN_TYPE_ACCESS);

        if (tokenRevocationService.isTokenRevoked(parsed.jti(), parsed.familyId())) {
            log.warn("Rejected revoked access token jti='{}' family='{}' subject='{}'",
                    parsed.jti(), parsed.familyId(), parsed.subject());
            throw new InvalidJwtTokenException("JWT token has been revoked");
        }

        List<SimpleGrantedAuthority> authorities = parsed.roles().stream()
                .map(SimpleGrantedAuthority::new)
                .toList();
        return new UsernamePasswordAuthenticationToken(parsed.subject(), parsed, authorities);
    }

    public ParsedToken parseAndVerifyRefreshToken(String refreshToken) {
        ParsedToken parsed = parseAndVerify(refreshToken, TOKEN_TYPE_REFRESH);
        if (tokenRevocationService.isTokenRevoked(parsed.jti(), parsed.familyId())) {
            log.warn("Rejected revoked refresh token jti='{}' family='{}' subject='{}'",
                    parsed.jti(), parsed.familyId(), parsed.subject());
            throw new InvalidJwtTokenException("Refresh token has been revoked");
        }
        return parsed;
    }

    public ParsedToken parseAndVerifyAnyToken(String token) {
        return parseAndVerify(token, null);
    }

    private ParsedToken parseAndVerify(String token, String expectedTokenType) {
        if (token == null || token.isBlank()) {
            throw new InvalidJwtTokenException("JWT token is missing or blank");
        }
        if (token.length() > jwtProperties.getMaxTokenLength()) {
            log.warn("Rejected oversized JWT token: length={} exceeds maxTokenLength={}",
                    token.length(), jwtProperties.getMaxTokenLength());
            throw new InvalidJwtTokenException("JWT token exceeds maximum permitted length");
        }

        try {
            Claims claims = Jwts.parser()
                    .verifyWith(signingKey)
                    .requireIssuer(jwtProperties.getIssuer())
                    .clockSkewSeconds(jwtProperties.getClockSkewSeconds())
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();

            String subject = claims.getSubject();
            if (subject == null || subject.isBlank()) {
                log.warn("Rejected JWT token without a valid subject");
                throw new InvalidJwtTokenException("JWT token subject is missing");
            }

            String tokenType = claims.get(TOKEN_TYPE_CLAIM, String.class);
            if (expectedTokenType != null && !expectedTokenType.equals(tokenType)) {
                log.warn("Rejected JWT token for subject='{}': expected token_type='{}' but got '{}'",
                        subject, expectedTokenType, tokenType);
                throw new InvalidJwtTokenException("Invalid token type; expected " + expectedTokenType + " token");
            }

            String jti = claims.getId();
            if (jti == null || jti.isBlank()) {
                log.warn("Rejected JWT token for subject='{}': missing jti claim", subject);
                throw new InvalidJwtTokenException("JWT token id (jti) is missing");
            }

            String familyId = claims.get(FAMILY_CLAIM, String.class);
            if (familyId == null || familyId.isBlank()) {
                log.warn("Rejected JWT token for subject='{}': missing family claim", subject);
                throw new InvalidJwtTokenException("JWT token family is missing");
            }

            Object rawRoles = claims.get(ROLES_CLAIM);
            if (!(rawRoles instanceof List<?> roleList) || roleList.isEmpty()) {
                log.warn("Rejected JWT token for subject='{}': missing or invalid roles claim", subject);
                throw new InvalidJwtTokenException("JWT token is missing valid role claims");
            }

            List<String> roles = new ArrayList<>(roleList.size());
            for (Object item : roleList) {
                if (!(item instanceof String roleName) || roleName.isBlank()) {
                    log.warn("Rejected JWT token for subject='{}': non-string role entry", subject);
                    throw new InvalidJwtTokenException("JWT token contains malformed role entry");
                }
                if (!allowedRoles.contains(roleName)) {
                    log.warn("Rejected JWT token for subject='{}': disallowed role='{}'", subject, roleName);
                    throw new InvalidJwtTokenException("JWT token contains unrecognized or disallowed role");
                }
                roles.add(roleName);
            }

            Date expDate = claims.getExpiration();
            Instant expiresAt = expDate != null ? expDate.toInstant() : Instant.now().plusMillis(jwtProperties.getRefreshExpirationMs());

            return new ParsedToken(jti, familyId, subject, tokenType, List.copyOf(roles), expiresAt);
        } catch (ExpiredJwtException ex) {
            log.warn("Rejected expired JWT token: {}", ex.getMessage());
            throw new InvalidJwtTokenException("JWT token has expired", ex);
        } catch (InvalidJwtTokenException ex) {
            throw ex;
        } catch (JwtException | IllegalArgumentException ex) {
            log.warn("Rejected invalid or tampered JWT token: {}", ex.getMessage());
            throw new InvalidJwtTokenException("JWT token signature or structure is invalid", ex);
        }
    }

    private void validateIssueInputs(String username, List<String> roles) {
        if (username == null || username.isBlank()) {
            throw new IllegalArgumentException("Username must not be blank when issuing JWT");
        }
        if (roles == null || roles.isEmpty()) {
            throw new IllegalArgumentException("At least one role is required when issuing JWT");
        }
        for (String role : roles) {
            if (role == null || !allowedRoles.contains(role)) {
                log.warn("Rejected JWT issuance for user='{}' due to disallowed role='{}'", username, role);
                throw new IllegalArgumentException("Role is not permitted by configuration: " + role);
            }
        }
    }

    private String buildToken(
            String username,
            List<String> roles,
            String tokenType,
            String familyId,
            Instant issuedAt,
            Instant expiry
    ) {
        String token = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject(username)
                .issuer(jwtProperties.getIssuer())
                .issuedAt(Date.from(issuedAt))
                .expiration(Date.from(expiry))
                .claim(TOKEN_TYPE_CLAIM, tokenType)
                .claim(FAMILY_CLAIM, familyId)
                .claim(ROLES_CLAIM, List.copyOf(roles))
                .signWith(signingKey, Jwts.SIG.HS256)
                .compact();

        if (token.length() > jwtProperties.getMaxTokenLength()) {
            throw new IllegalStateException("Generated token exceeds configured max-token-length");
        }
        return token;
    }

    public long getAccessExpirationMs() {
        return jwtProperties.getAccessExpirationMs();
    }

    public long getRefreshExpirationMs() {
        return jwtProperties.getRefreshExpirationMs();
    }

    public record TokenPair(
            String accessToken,
            String refreshToken,
            long accessExpiresInMs,
            long refreshExpiresInMs,
            String familyId
    ) {
    }

    public record ParsedToken(
            String jti,
            String familyId,
            String subject,
            String tokenType,
            List<String> roles,
            Instant expiresAt
    ) {
    }
}
