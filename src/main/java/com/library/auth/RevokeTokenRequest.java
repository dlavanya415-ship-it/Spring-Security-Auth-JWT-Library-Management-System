package com.library.auth;

public record RevokeTokenRequest(
        String token,
        String jti,
        String familyId,
        String reason
) {
}
