package com.library.catalog;

import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/books")
public class BookController {

    private final CatalogService catalogService;

    public BookController(CatalogService catalogService) {
        this.catalogService = catalogService;
    }

    @GetMapping
    public ResponseEntity<List<Book>> listBooks(@RequestParam(required = false) String search) {
        return ResponseEntity.ok(catalogService.listBooks(search));
    }

    @GetMapping("/{id}")
    public ResponseEntity<Book> getBook(@PathVariable String id) {
        return ResponseEntity.ok(catalogService.getBookById(id));
    }

    @PostMapping
    public ResponseEntity<Book> createBook(
            @Valid @RequestBody CreateBookRequest request,
            Authentication authentication
    ) {
        Book created = catalogService.createBook(request, authentication.getName());
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @PostMapping("/batch")
    public ResponseEntity<List<Book>> createBatch(
            @Valid @RequestBody BatchBookRequest request,
            Authentication authentication
    ) {
        List<Book> created = catalogService.createBatch(request, authentication.getName());
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Map<String, Object>> deleteBook(
            @PathVariable String id,
            Authentication authentication
    ) {
        Book deleted = catalogService.deleteBook(id, authentication.getName());
        return ResponseEntity.ok(Map.of(
                "deletedId", deleted.id(),
                "isbn", deleted.isbn(),
                "message", "Book removed from catalog"
        ));
    }
}
