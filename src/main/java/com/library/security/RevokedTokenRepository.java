package com.library.security;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;

public interface RevokedTokenRepository extends JpaRepository<RevokedTokenEntity, String> {

    long countByEntryTypeAndExpiresAtAfter(RevokedTokenEntity.EntryType entryType, Instant now);

    @Modifying
    @Query("DELETE FROM RevokedTokenEntity r WHERE r.expiresAt < :cutoff")
    int deleteExpired(@Param("cutoff") Instant cutoff);
}
