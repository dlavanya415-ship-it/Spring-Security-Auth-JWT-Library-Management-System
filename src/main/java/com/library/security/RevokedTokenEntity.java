package com.library.security;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

import java.time.Instant;

@Entity
@Table(
        name = "revoked_tokens",
        indexes = @Index(name = "idx_revoked_tokens_expiry", columnList = "expiresAt")
)
public class RevokedTokenEntity {

    public enum EntryType {
        REVOKED_JTI,
        ROTATED_REFRESH,
        REVOKED_FAMILY
    }

    @Id
    @Column(name = "token_key", length = 160, nullable = false, updatable = false)
    private String tokenKey;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private EntryType entryType;

    @Column(nullable = false)
    private Instant expiresAt;

    @Column(nullable = false, length = 160)
    private String reason;

    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    protected RevokedTokenEntity() {
    }

    public RevokedTokenEntity(
            String tokenKey,
            EntryType entryType,
            Instant expiresAt,
            String reason,
            Instant createdAt
    ) {
        this.tokenKey = tokenKey;
        this.entryType = entryType;
        this.expiresAt = expiresAt;
        this.reason = reason;
        this.createdAt = createdAt;
    }

    public String getTokenKey() {
        return tokenKey;
    }

    public EntryType getEntryType() {
        return entryType;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public String getReason() {
        return reason;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
