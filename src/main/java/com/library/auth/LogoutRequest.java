package com.library.auth;

public record LogoutRequest(
        String refreshToken
) {
}
