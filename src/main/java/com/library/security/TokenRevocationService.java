package com.library.security;

import com.library.config.SecurityProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.concurrent.atomic.AtomicLong;

@Service
public class TokenRevocationService {

    private static final Logger log = LoggerFactory.getLogger(TokenRevocationService.class);
    private static final String PREFIX_JTI = "jti:";
    private static final String PREFIX_ROTATED = "rotated:";
    private static final String PREFIX_FAMILY = "family:";

    private final SecurityProperties securityProperties;
    private final RevokedTokenRepository revokedTokenRepository;
    private final AtomicLong lastCleanupMillis = new AtomicLong(System.currentTimeMillis());

    public TokenRevocationService(
            SecurityProperties securityProperties,
            RevokedTokenRepository revokedTokenRepository
    ) {
        this.securityProperties = securityProperties;
        this.revokedTokenRepository = revokedTokenRepository;
    }

    @Transactional
    public void revokeTokenId(String jti, Instant expiresAt, String reason) {
        if (!isEnabled() || jti == null || jti.isBlank()) {
            return;
        }
        cleanupIfDue();
        enforceCapacity();
        Instant effectiveExpiry = normalizeExpiry(expiresAt);
        revokedTokenRepository.saveAndFlush(new RevokedTokenEntity(
                PREFIX_JTI + jti,
                RevokedTokenEntity.EntryType.REVOKED_JTI,
                effectiveExpiry,
                truncateReason(reason),
                Instant.now()
        ));
        log.info("Persisted token jti='{}' in revocation denylist (reason='{}', expiresAt={})",
                jti, reason, effectiveExpiry);
    }

    @Transactional
    public void revokeFamily(String familyId, Instant expiresAt, String reason) {
        if (!isEnabled() || familyId == null || familyId.isBlank()) {
            return;
        }
        cleanupIfDue();
        enforceCapacity();
        Instant effectiveExpiry = normalizeExpiry(expiresAt);
        revokedTokenRepository.saveAndFlush(new RevokedTokenEntity(
                PREFIX_FAMILY + familyId,
                RevokedTokenEntity.EntryType.REVOKED_FAMILY,
                effectiveExpiry,
                truncateReason(reason),
                Instant.now()
        ));
        log.warn("Persisted revoked token family='{}' (reason='{}', expiresAt={})",
                familyId, reason, effectiveExpiry);
    }

    @Transactional(noRollbackFor = InvalidJwtTokenException.class)
    public void consumeRefreshTokenOrDetectReuse(String jti, String familyId, Instant expiresAt, String subject) {
        if (!isEnabled()) {
            return;
        }
        cleanupIfDue();
        if (isTokenRevoked(jti, familyId)) {
            log.warn("Rejected revoked refresh token jti='{}' family='{}' subject='{}'", jti, familyId, subject);
            throw new InvalidJwtTokenException("Refresh token has been revoked");
        }

        String rotatedKey = PREFIX_ROTATED + jti;
        Instant effectiveExpiry = normalizeExpiry(expiresAt);
        if (revokedTokenRepository.existsById(rotatedKey)) {
            log.error("Security alert: refresh token reuse detected for subject='{}' family='{}' jti='{}'",
                    subject, familyId, jti);
            if (securityProperties.getRevocation().isRevokeFamilyOnReuse()) {
                revokedTokenRepository.saveAndFlush(new RevokedTokenEntity(
                        PREFIX_FAMILY + familyId,
                        RevokedTokenEntity.EntryType.REVOKED_FAMILY,
                        effectiveExpiry,
                        "refresh-token-reuse-detected",
                        Instant.now()
                ));
                log.warn("Committed family revocation for compromised family='{}'", familyId);
            }
            throw new InvalidJwtTokenException("Refresh token was already rotated; token family revoked");
        }

        enforceCapacity();
        revokedTokenRepository.saveAndFlush(new RevokedTokenEntity(
                rotatedKey,
                RevokedTokenEntity.EntryType.ROTATED_REFRESH,
                effectiveExpiry,
                "rotated-single-use",
                Instant.now()
        ));
    }

    @Transactional(readOnly = true)
    public boolean isTokenRevoked(String jti, String familyId) {
        if (!isEnabled()) {
            return false;
        }
        Instant now = Instant.now();
        if (jti != null && isActivePersistedEntry(PREFIX_JTI + jti, now)) {
            return true;
        }
        return familyId != null && isActivePersistedEntry(PREFIX_FAMILY + familyId, now);
    }

    @Transactional(readOnly = true)
    public int getRevokedTokenCount() {
        return (int) revokedTokenRepository.countByEntryTypeAndExpiresAtAfter(
                RevokedTokenEntity.EntryType.REVOKED_JTI, Instant.now());
    }

    @Transactional(readOnly = true)
    public int getRevokedFamilyCount() {
        return (int) revokedTokenRepository.countByEntryTypeAndExpiresAtAfter(
                RevokedTokenEntity.EntryType.REVOKED_FAMILY, Instant.now());
    }

    @Transactional
    public void clearAll() {
        revokedTokenRepository.deleteAllInBatch();
    }

    private boolean isEnabled() {
        return securityProperties.getRevocation().isEnabled();
    }

    private Instant normalizeExpiry(Instant expiresAt) {
        if (expiresAt != null) {
            return expiresAt;
        }
        return Instant.now().plusMillis(securityProperties.getJwt().getRefreshExpirationMs());
    }

    private boolean isActivePersistedEntry(String tokenKey, Instant now) {
        return revokedTokenRepository.findById(tokenKey)
                .map(entry -> !entry.getExpiresAt().isBefore(now))
                .orElse(false);
    }

    private void cleanupIfDue() {
        long nowMs = System.currentTimeMillis();
        long interval = securityProperties.getRevocation().getCleanupIntervalMs();
        long last = lastCleanupMillis.get();
        if (nowMs - last >= interval && lastCleanupMillis.compareAndSet(last, nowMs)) {
            int deleted = revokedTokenRepository.deleteExpired(Instant.now());
            if (deleted > 0) {
                log.debug("Pruned {} expired denylist entries", deleted);
            }
        }
    }

    private void enforceCapacity() {
        int maxEntries = securityProperties.getRevocation().getMaxDenylistEntries();
        if (revokedTokenRepository.count() >= maxEntries) {
            revokedTokenRepository.deleteExpired(Instant.now());
        }
    }

    private String truncateReason(String reason) {
        if (reason == null || reason.isBlank()) {
            return "unspecified";
        }
        return reason.length() > 160 ? reason.substring(0, 160) : reason;
    }
}
