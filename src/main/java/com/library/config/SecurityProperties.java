package com.library.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.util.ArrayList;
import java.util.List;

@Validated
@ConfigurationProperties(prefix = "library.security")
public class SecurityProperties {

    @Valid
    private JwtProperties jwt = new JwtProperties();

    @Valid
    private RevocationProperties revocation = new RevocationProperties();

    @Valid
    private RbacProperties rbac = new RbacProperties();

    @Valid
    private RequestProperties request = new RequestProperties();

    @Valid
    private AuthProperties auth = new AuthProperties();

    @Valid
    private CatalogProperties catalog = new CatalogProperties();

    public JwtProperties getJwt() {
        return jwt;
    }

    public void setJwt(JwtProperties jwt) {
        this.jwt = jwt;
    }

    public RevocationProperties getRevocation() {
        return revocation;
    }

    public void setRevocation(RevocationProperties revocation) {
        this.revocation = revocation;
    }

    public RbacProperties getRbac() {
        return rbac;
    }

    public void setRbac(RbacProperties rbac) {
        this.rbac = rbac;
    }

    public RequestProperties getRequest() {
        return request;
    }

    public void setRequest(RequestProperties request) {
        this.request = request;
    }

    public AuthProperties getAuth() {
        return auth;
    }

    public void setAuth(AuthProperties auth) {
        this.auth = auth;
    }

    public CatalogProperties getCatalog() {
        return catalog;
    }

    public void setCatalog(CatalogProperties catalog) {
        this.catalog = catalog;
    }

    public static class JwtProperties {
        @NotBlank(message = "JWT signing secret must be configured via JWT_SECRET")
        private String secret;

        @NotBlank(message = "JWT issuer must be configured")
        private String issuer;

        @Min(value = 1000, message = "JWT access-expiration-ms must be at least 1000ms")
        private long accessExpirationMs;

        @Min(value = 2000, message = "JWT refresh-expiration-ms must be at least 2000ms")
        private long refreshExpirationMs;

        @Min(value = 0, message = "JWT clock-skew-seconds cannot be negative")
        private long clockSkewSeconds;

        @Min(value = 128, message = "JWT max-token-length must be at least 128 bytes")
        private int maxTokenLength;

        @NotEmpty(message = "JWT allowed-roles must contain at least one role")
        private List<String> allowedRoles = new ArrayList<>();

        public String getSecret() {
            return secret;
        }

        public void setSecret(String secret) {
            this.secret = secret;
        }

        public String getIssuer() {
            return issuer;
        }

        public void setIssuer(String issuer) {
            this.issuer = issuer;
        }

        public long getAccessExpirationMs() {
            return accessExpirationMs;
        }

        public void setAccessExpirationMs(long accessExpirationMs) {
            this.accessExpirationMs = accessExpirationMs;
        }

        public long getRefreshExpirationMs() {
            return refreshExpirationMs;
        }

        public void setRefreshExpirationMs(long refreshExpirationMs) {
            this.refreshExpirationMs = refreshExpirationMs;
        }

        public long getClockSkewSeconds() {
            return clockSkewSeconds;
        }

        public void setClockSkewSeconds(long clockSkewSeconds) {
            this.clockSkewSeconds = clockSkewSeconds;
        }

        public int getMaxTokenLength() {
            return maxTokenLength;
        }

        public void setMaxTokenLength(int maxTokenLength) {
            this.maxTokenLength = maxTokenLength;
        }

        public List<String> getAllowedRoles() {
            return allowedRoles;
        }

        public void setAllowedRoles(List<String> allowedRoles) {
            this.allowedRoles = allowedRoles;
        }
    }

    public static class RevocationProperties {
        private boolean enabled = true;

        @Min(value = 10, message = "Revocation max-denylist-entries must be at least 10")
        private int maxDenylistEntries = 10000;

        @Min(value = 1000, message = "Revocation cleanup-interval-ms must be at least 1000ms")
        private long cleanupIntervalMs = 60000;

        private boolean revokeFamilyOnReuse = true;

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public int getMaxDenylistEntries() {
            return maxDenylistEntries;
        }

        public void setMaxDenylistEntries(int maxDenylistEntries) {
            this.maxDenylistEntries = maxDenylistEntries;
        }

        public long getCleanupIntervalMs() {
            return cleanupIntervalMs;
        }

        public void setCleanupIntervalMs(long cleanupIntervalMs) {
            this.cleanupIntervalMs = cleanupIntervalMs;
        }

        public boolean isRevokeFamilyOnReuse() {
            return revokeFamilyOnReuse;
        }

        public void setRevokeFamilyOnReuse(boolean revokeFamilyOnReuse) {
            this.revokeFamilyOnReuse = revokeFamilyOnReuse;
        }
    }

    public static class RbacProperties {
        @NotEmpty(message = "RBAC read-roles must be configured")
        private List<String> readRoles = new ArrayList<>();

        @NotEmpty(message = "RBAC write-roles must be configured")
        private List<String> writeRoles = new ArrayList<>();

        @NotEmpty(message = "RBAC admin-roles must be configured")
        private List<String> adminRoles = new ArrayList<>();

        public List<String> getReadRoles() {
            return readRoles;
        }

        public void setReadRoles(List<String> readRoles) {
            this.readRoles = readRoles;
        }

        public List<String> getWriteRoles() {
            return writeRoles;
        }

        public void setWriteRoles(List<String> writeRoles) {
            this.writeRoles = writeRoles;
        }

        public List<String> getAdminRoles() {
            return adminRoles;
        }

        public void setAdminRoles(List<String> adminRoles) {
            this.adminRoles = adminRoles;
        }
    }

    public static class RequestProperties {
        @Min(value = 1024, message = "Request max-payload-bytes must be at least 1024 bytes")
        private int maxPayloadBytes;

        public int getMaxPayloadBytes() {
            return maxPayloadBytes;
        }

        public void setMaxPayloadBytes(int maxPayloadBytes) {
            this.maxPayloadBytes = maxPayloadBytes;
        }
    }

    public static class AuthProperties {
        @Min(value = 1, message = "Auth max-username-length must be positive")
        private int maxUsernameLength;

        @Min(value = 1, message = "Auth max-password-length must be positive")
        private int maxPasswordLength;

        @Valid
        private List<AccountProperties> accounts = new ArrayList<>();

        public int getMaxUsernameLength() {
            return maxUsernameLength;
        }

        public void setMaxUsernameLength(int maxUsernameLength) {
            this.maxUsernameLength = maxUsernameLength;
        }

        public int getMaxPasswordLength() {
            return maxPasswordLength;
        }

        public void setMaxPasswordLength(int maxPasswordLength) {
            this.maxPasswordLength = maxPasswordLength;
        }

        public List<AccountProperties> getAccounts() {
            return accounts;
        }

        public void setAccounts(List<AccountProperties> accounts) {
            this.accounts = accounts;
        }
    }

    public static class AccountProperties {
        @NotBlank
        private String username;

        @NotBlank
        private String password;

        @NotEmpty
        private List<String> roles = new ArrayList<>();

        public String getUsername() {
            return username;
        }

        public void setUsername(String username) {
            this.username = username;
        }

        public String getPassword() {
            return password;
        }

        public void setPassword(String password) {
            this.password = password;
        }

        public List<String> getRoles() {
            return roles;
        }

        public void setRoles(List<String> roles) {
            this.roles = roles;
        }
    }

    public static class CatalogProperties {
        @Min(1)
        private int maxBatchSize;

        @Min(1)
        private int maxIsbnLength;

        @Min(1)
        private int maxTitleLength;

        @Min(1)
        private int maxAuthorLength;

        @Min(1)
        private int maxSearchLength = 100;

        @Min(1)
        private int maxIdLength = 64;

        private int minPublishedYear;

        private int maxPublishedYear;

        @Min(1)
        private int maxCopies;

        private boolean seedEnabled;

        public int getMaxBatchSize() {
            return maxBatchSize;
        }

        public void setMaxBatchSize(int maxBatchSize) {
            this.maxBatchSize = maxBatchSize;
        }

        public int getMaxIsbnLength() {
            return maxIsbnLength;
        }

        public void setMaxIsbnLength(int maxIsbnLength) {
            this.maxIsbnLength = maxIsbnLength;
        }

        public int getMaxTitleLength() {
            return maxTitleLength;
        }

        public void setMaxTitleLength(int maxTitleLength) {
            this.maxTitleLength = maxTitleLength;
        }

        public int getMaxAuthorLength() {
            return maxAuthorLength;
        }

        public void setMaxAuthorLength(int maxAuthorLength) {
            this.maxAuthorLength = maxAuthorLength;
        }

        public int getMaxSearchLength() {
            return maxSearchLength;
        }

        public void setMaxSearchLength(int maxSearchLength) {
            this.maxSearchLength = maxSearchLength;
        }

        public int getMaxIdLength() {
            return maxIdLength;
        }

        public void setMaxIdLength(int maxIdLength) {
            this.maxIdLength = maxIdLength;
        }

        public int getMinPublishedYear() {
            return minPublishedYear;
        }

        public void setMinPublishedYear(int minPublishedYear) {
            this.minPublishedYear = minPublishedYear;
        }

        public int getMaxPublishedYear() {
            return maxPublishedYear;
        }

        public void setMaxPublishedYear(int maxPublishedYear) {
            this.maxPublishedYear = maxPublishedYear;
        }

        public int getMaxCopies() {
            return maxCopies;
        }

        public void setMaxCopies(int maxCopies) {
            this.maxCopies = maxCopies;
        }

        public boolean isSeedEnabled() {
            return seedEnabled;
        }

        public void setSeedEnabled(boolean seedEnabled) {
            this.seedEnabled = seedEnabled;
        }
    }
}
