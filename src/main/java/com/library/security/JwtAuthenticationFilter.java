package com.library.security;

import com.library.config.SecurityProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.lang.NonNull;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(JwtAuthenticationFilter.class);
    private static final String BEARER_PREFIX = "Bearer ";
    public static final String AUTH_ERROR_ATTRIBUTE = "library.auth.error";

    private final JwtTokenProvider jwtTokenProvider;
    private final SecurityProperties securityProperties;

    public JwtAuthenticationFilter(JwtTokenProvider jwtTokenProvider, SecurityProperties securityProperties) {
        this.jwtTokenProvider = jwtTokenProvider;
        this.securityProperties = securityProperties;
    }

    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain
    ) throws ServletException, IOException {
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);

        if (header == null) {
            filterChain.doFilter(request, response);
            return;
        }

        if (header.isBlank() || !header.startsWith(BEARER_PREFIX)) {
            log.warn("Malformed Authorization header on {} {}", request.getMethod(), request.getRequestURI());
            SecurityContextHolder.clearContext();
            request.setAttribute(AUTH_ERROR_ATTRIBUTE, "Authorization header must use Bearer token format");
            filterChain.doFilter(request, response);
            return;
        }

        String token = header.substring(BEARER_PREFIX.length()).trim();
        int maxTokenLength = securityProperties.getJwt().getMaxTokenLength();

        if (token.isEmpty()) {
            log.warn("Empty Bearer token supplied on {} {}", request.getMethod(), request.getRequestURI());
            SecurityContextHolder.clearContext();
            request.setAttribute(AUTH_ERROR_ATTRIBUTE, "Bearer token must not be empty");
            filterChain.doFilter(request, response);
            return;
        }

        if (token.length() > maxTokenLength) {
            log.warn("Oversized Bearer token ({} chars > max {}) on {} {}",
                    token.length(), maxTokenLength, request.getMethod(), request.getRequestURI());
            SecurityContextHolder.clearContext();
            request.setAttribute(AUTH_ERROR_ATTRIBUTE, "Bearer token exceeds maximum permitted length");
            filterChain.doFilter(request, response);
            return;
        }

        try {
            Authentication authentication = jwtTokenProvider.validateAndAuthenticate(token);
            SecurityContextHolder.getContext().setAuthentication(authentication);
            log.debug("Authenticated principal='{}' with authorities={} for {} {}",
                    authentication.getName(),
                    authentication.getAuthorities(),
                    request.getMethod(),
                    request.getRequestURI());
        } catch (InvalidJwtTokenException ex) {
            SecurityContextHolder.clearContext();
            request.setAttribute(AUTH_ERROR_ATTRIBUTE, ex.getMessage());
            log.warn("JWT authentication failed on {} {}: {}",
                    request.getMethod(), request.getRequestURI(), ex.getMessage());
        }

        filterChain.doFilter(request, response);
    }
}
