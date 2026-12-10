package com.library.catalog;

import java.time.Instant;

public record Book(
        String id,
        String isbn,
        String title,
        String author,
        int publishedYear,
        int availableCopies,
        Instant createdAt
) {
}
