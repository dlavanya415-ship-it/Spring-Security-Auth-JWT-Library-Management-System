package com.library.catalog;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

public record CreateBookRequest(
        @NotBlank(message = "ISBN must not be blank")
        String isbn,

        @NotBlank(message = "Title must not be blank")
        String title,

        @NotBlank(message = "Author must not be blank")
        String author,

        @NotNull(message = "Published year is required")
        Integer publishedYear,

        @NotNull(message = "Available copies count is required")
        Integer availableCopies
) {
}
