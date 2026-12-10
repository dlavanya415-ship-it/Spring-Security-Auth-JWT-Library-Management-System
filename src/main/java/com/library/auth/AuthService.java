package com.library.auth;

import com.library.config.SecurityProperties;
import com.library.exception.ValidationException;
import com.library.security.JwtTokenProvider;
import com.library.security.TokenRevocationService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);
    private static final int MAX_ID_FIELD_LENGTH = 128;

    private final SecurityProperties securityProperties;
    private final JwtTokenProvider jwtTokenProvider;
    private final TokenRevocationService tokenRevocationService;
    private final PasswordEncoder passwordEncoder;
    private final Map<String, StoredAccount> accounts = new ConcurrentHashMap<>();

    public AuthService(
            SecurityProperties securityProperties,
            JwtTokenProvider jwtTokenProvider,
            TokenRevocationService tokenRevocationService,
            PasswordEncoder passwordEncoder
    ) {
        this.securityProperties = securityProperties;
        this.jwtTokenProvider = jwtTokenProvider;
        this.tokenRevocationService = tokenRevocationService;
        this.passwordEncoder = passwordEncoder;

        for (SecurityProperties.AccountProperties account : securityProperties.getAuth().getAccounts()) {
            String rawOrHashed = account.getPassword();
            String encoded = rawOrHashed.startsWith("$2a$") || rawOrHashed.startsWith("$2b$") || rawOrHashed.startsWith("$2y$")
                    ? rawOrHashed
                    : passwordEncoder.encode(rawOrHashed);
            accounts.put(account.getUsername(), new StoredAccount(account.getUsername(), encoded, List.copyOf(account.getRoles())));
        }
        log.info("Loaded {} externalized auth accounts", accounts.size());
    }

    public TokenResponse issueToken(TokenRequest request) {
        String username = request.username().trim();
        String password = request.password();

        int maxUserLen = securityProperties.getAuth().getMaxUsernameLength();
        int maxPassLen = securityProperties.getAuth().getMaxPasswordLength();

        if (username.length() > maxUserLen) {
            throw new ValidationException("Username exceeds maximum permitted length of " + maxUserLen + " characters");
        }
        if (password.length() > maxPassLen) {
            throw new ValidationException("Password exceeds maximum permitted length of " + maxPassLen + " characters");
        }

        StoredAccount account = accounts.get(username);
        if (account == null || !passwordEncoder.matches(password, account.passwordHash())) {
            log.warn("Failed token issuance attempt for username='{}'", username);
            throw new BadCredentialsException("Invalid username or password");
        }

        JwtTokenProvider.TokenPair pair = jwtTokenProvider.generateTokenPair(account.username(), account.roles());
        return toResponse(pair, account.username(), account.roles());
    }

    public TokenResponse refresh(RefreshTokenRequest request) {
        String refreshToken = request.refreshToken().trim();
        int maxTokenLength = securityProperties.getJwt().getMaxTokenLength();
        if (refreshToken.length() > maxTokenLength) {
            log.warn("Rejected oversized refresh token ({} chars > max {})", refreshToken.length(), maxTokenLength);
            throw new ValidationException("Refresh token exceeds maximum permitted length of " + maxTokenLength + " characters");
        }

        JwtTokenProvider.ParsedToken parsed = jwtTokenProvider.parseAndVerifyRefreshToken(refreshToken);
        tokenRevocationService.consumeRefreshTokenOrDetectReuse(
                parsed.jti(),
                parsed.familyId(),
                parsed.expiresAt(),
                parsed.subject()
        );

        JwtTokenProvider.TokenPair rotated = jwtTokenProvider.generateTokenPair(
                parsed.subject(),
                parsed.roles(),
                parsed.familyId()
        );
        log.info("Rotated refresh token for subject='{}' family='{}'", parsed.subject(), parsed.familyId());
        return toResponse(rotated, parsed.subject(), parsed.roles());
    }

    public Map<String, Object> logout(Authentication authentication, LogoutRequest request) {
        if (authentication != null && authentication.getCredentials() instanceof JwtTokenProvider.ParsedToken accessToken) {
            tokenRevocationService.revokeTokenId(accessToken.jti(), accessToken.expiresAt(), "user-logout");
        }

        String revokedFamily = null;
        if (request != null && request.refreshToken() != null) {
            String rawRefresh = request.refreshToken().trim();
            if (rawRefresh.isEmpty()) {
                throw new ValidationException("Refresh token must not be blank when provided");
            }
            int maxTokenLength = securityProperties.getJwt().getMaxTokenLength();
            if (rawRefresh.length() > maxTokenLength) {
                throw new ValidationException("Refresh token exceeds maximum permitted length of " + maxTokenLength + " characters");
            }
            JwtTokenProvider.ParsedToken parsedRefresh = jwtTokenProvider.parseAndVerifyRefreshToken(rawRefresh);
            tokenRevocationService.revokeTokenId(parsedRefresh.jti(), parsedRefresh.expiresAt(), "user-logout");
            tokenRevocationService.revokeFamily(parsedRefresh.familyId(), parsedRefresh.expiresAt(), "user-logout");
            revokedFamily = parsedRefresh.familyId();
        }

        String subject = authentication != null ? authentication.getName() : "unknown";
        log.info("Completed logout revocation for subject='{}' family='{}'", subject, revokedFamily);
        return Map.of(
                "message", "Session tokens revoked",
                "subject", subject,
                "revokedFamily", revokedFamily != null ? revokedFamily : "access-only"
        );
    }

    public Map<String, Object> revokeCompromised(RevokeTokenRequest request, String actor) {
        if (request == null) {
            throw new ValidationException("Revocation request body must not be empty");
        }

        boolean hasToken = request.token() != null && !request.token().isBlank();
        boolean hasJti = request.jti() != null && !request.jti().isBlank();
        boolean hasFamily = request.familyId() != null && !request.familyId().isBlank();

        if (!hasToken && !hasJti && !hasFamily) {
            throw new ValidationException("Provide at least one of token, jti, or familyId to revoke");
        }

        String reason = (request.reason() != null && !request.reason().isBlank())
                ? request.reason().trim()
                : "admin-compromise-revocation";
        if (reason.length() > MAX_ID_FIELD_LENGTH) {
            throw new ValidationException("Reason exceeds maximum permitted length of " + MAX_ID_FIELD_LENGTH + " characters");
        }

        Instant defaultExpiry = Instant.now().plusMillis(jwtTokenProvider.getRefreshExpirationMs());
        String revokedTarget = null;

        if (hasToken) {
            String rawToken = request.token().trim();
            if (rawToken.length() > securityProperties.getJwt().getMaxTokenLength()) {
                throw new ValidationException("Token exceeds maximum permitted length");
            }
            JwtTokenProvider.ParsedToken parsed = jwtTokenProvider.parseAndVerifyAnyToken(rawToken);
            tokenRevocationService.revokeTokenId(parsed.jti(), parsed.expiresAt(), reason);
            revokedTarget = parsed.jti();
        }
        if (hasJti) {
            String jti = request.jti().trim();
            if (jti.length() > MAX_ID_FIELD_LENGTH) {
                throw new ValidationException("jti exceeds maximum permitted length of " + MAX_ID_FIELD_LENGTH + " characters");
            }
            tokenRevocationService.revokeTokenId(jti, defaultExpiry, reason);
            revokedTarget = jti;
        }
        if (hasFamily) {
            String familyId = request.familyId().trim();
            if (familyId.length() > MAX_ID_FIELD_LENGTH) {
                throw new ValidationException("familyId exceeds maximum permitted length of " + MAX_ID_FIELD_LENGTH + " characters");
            }
            tokenRevocationService.revokeFamily(familyId, defaultExpiry, reason);
            revokedTarget = familyId;
        }

        log.warn("Admin principal='{}' revoked compromised target='{}' reason='{}'", actor, revokedTarget, reason);
        return Map.of(
                "message", "Token revocation recorded",
                "revokedBy", actor,
                "reason", reason
        );
    }

    private TokenResponse toResponse(JwtTokenProvider.TokenPair pair, String subject, List<String> roles) {
        return new TokenResponse(
                pair.accessToken(),
                pair.refreshToken(),
                "Bearer",
                pair.accessExpiresInMs(),
                pair.refreshExpiresInMs(),
                subject,
                roles,
                pair.familyId()
        );
    }

    private record StoredAccount(String username, String passwordHash, List<String> roles) {
    }
}
