package com.library.catalog;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotEmpty;

import java.util.List;

public record BatchBookRequest(
        @NotEmpty(message = "Batch books list must not be empty")
        @Valid
        List<CreateBookRequest> books
) {
}
