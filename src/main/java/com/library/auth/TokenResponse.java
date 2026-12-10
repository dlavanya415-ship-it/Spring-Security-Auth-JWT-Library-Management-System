package com.library.auth;

import java.util.List;

public record TokenResponse(
        String accessToken,
        String refreshToken,
        String tokenType,
        long accessExpiresInMs,
        long refreshExpiresInMs,
        String subject,
        List<String> roles,
        String familyId
) {
}
