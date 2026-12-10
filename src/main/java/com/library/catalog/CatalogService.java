package com.library.catalog;

import com.library.config.SecurityProperties;
import com.library.exception.DuplicateResourceException;
import com.library.exception.ResourceNotFoundException;
import com.library.exception.ValidationException;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

@Service
public class CatalogService {

    private static final Logger log = LoggerFactory.getLogger(CatalogService.class);
    private static final Pattern ISBN_PATTERN = Pattern.compile("^[0-9Xx\\-]+$");

    private final SecurityProperties securityProperties;
    private final BookRepository bookRepository;

    public CatalogService(SecurityProperties securityProperties, BookRepository bookRepository) {
        this.securityProperties = securityProperties;
        this.bookRepository = bookRepository;
    }

    @PostConstruct
    @Transactional
    public void initSeedData() {
        if (securityProperties.getCatalog().isSeedEnabled() && bookRepository.count() == 0) {
            seedDefaults();
        }
    }

    @Transactional(readOnly = true)
    public List<Book> listBooks(String search) {
        String query = search == null ? "" : search.trim();
        int maxSearchLen = securityProperties.getCatalog().getMaxSearchLength();
        if (query.length() > maxSearchLen) {
            throw new ValidationException("Search query exceeds maximum length of " + maxSearchLen + " characters");
        }

        List<BookEntity> entities = query.isEmpty()
                ? bookRepository.findAllOrdered()
                : bookRepository.searchOrdered(query);
        return entities.stream().map(BookEntity::toBook).toList();
    }

    @Transactional(readOnly = true)
    public Book getBookById(String id) {
        String validatedId = validateId(id);
        return bookRepository.findById(validatedId)
                .map(BookEntity::toBook)
                .orElseThrow(() -> new ResourceNotFoundException("Book not found with id: " + validatedId));
    }

    @Transactional
    public Book createBook(CreateBookRequest request, String actor) {
        BookEntity candidate = validateAndBuildEntity(request);
        ensureUniqueIsbn(candidate.getIsbn());
        BookEntity saved = bookRepository.saveAndFlush(candidate);
        log.info("Catalog entry persisted id='{}' isbn='{}' by principal='{}'",
                saved.getId(), saved.getIsbn(), actor);
        return saved.toBook();
    }

    @Transactional
    public List<Book> createBatch(BatchBookRequest batchRequest, String actor) {
        int maxBatch = securityProperties.getCatalog().getMaxBatchSize();
        List<CreateBookRequest> items = batchRequest.books();
        if (items.size() > maxBatch) {
            log.warn("Rejected batch create of {} items (limit {}) by principal='{}'", items.size(), maxBatch, actor);
            throw new ValidationException("Batch size " + items.size() + " exceeds maximum allowed limit of " + maxBatch);
        }

        List<BookEntity> staged = new ArrayList<>(items.size());
        Set<String> batchIsbns = new HashSet<>();
        for (int i = 0; i < items.size(); i++) {
            BookEntity candidate = validateAndBuildEntity(items.get(i));
            if (!batchIsbns.add(candidate.getIsbn().toLowerCase())) {
                throw new ValidationException("Duplicate ISBN in batch at index " + i + ": " + candidate.getIsbn());
            }
            ensureUniqueIsbn(candidate.getIsbn());
            staged.add(candidate);
        }

        List<BookEntity> saved = bookRepository.saveAllAndFlush(staged);
        log.info("Batch persisted {} catalog entries by principal='{}'", saved.size(), actor);
        return saved.stream().map(BookEntity::toBook).toList();
    }

    @Transactional
    public Book deleteBook(String id, String actor) {
        String validatedId = validateId(id);
        BookEntity existing = bookRepository.findById(validatedId)
                .orElseThrow(() -> new ResourceNotFoundException("Book not found with id: " + validatedId));
        bookRepository.delete(existing);
        bookRepository.flush();
        log.info("Catalog entry deleted id='{}' isbn='{}' by principal='{}'",
                existing.getId(), existing.getIsbn(), actor);
        return existing.toBook();
    }

    @Transactional
    public void clearCatalog(String actor) {
        long count = bookRepository.count();
        bookRepository.deleteAllInBatch();
        log.info("Catalog cleared ({} entries removed) by principal='{}'", count, actor);
    }

    @Transactional
    public void resetToSeed(String actor) {
        bookRepository.deleteAllInBatch();
        seedDefaults();
        log.info("Catalog reset to defaults by principal='{}'", actor);
    }

    @Transactional(readOnly = true)
    public int count() {
        return (int) bookRepository.count();
    }

    private String validateId(String id) {
        if (id == null || id.isBlank()) {
            throw new ValidationException("Book ID must not be blank");
        }
        String trimmed = id.trim();
        int maxIdLen = securityProperties.getCatalog().getMaxIdLength();
        if (trimmed.length() > maxIdLen) {
            throw new ValidationException("Book ID exceeds maximum length of " + maxIdLen + " characters");
        }
        return trimmed;
    }

    private BookEntity validateAndBuildEntity(CreateBookRequest request) {
        SecurityProperties.CatalogProperties limits = securityProperties.getCatalog();

        String isbn = request.isbn().trim();
        String title = request.title().trim();
        String author = request.author().trim();
        int year = request.publishedYear();
        int copies = request.availableCopies();

        if (isbn.length() > limits.getMaxIsbnLength()) {
            throw new ValidationException("ISBN exceeds maximum length of " + limits.getMaxIsbnLength() + " characters");
        }
        if (!ISBN_PATTERN.matcher(isbn).matches()) {
            throw new ValidationException("ISBN contains invalid characters");
        }
        if (title.length() > limits.getMaxTitleLength()) {
            throw new ValidationException("Title exceeds maximum length of " + limits.getMaxTitleLength() + " characters");
        }
        if (author.length() > limits.getMaxAuthorLength()) {
            throw new ValidationException("Author exceeds maximum length of " + limits.getMaxAuthorLength() + " characters");
        }
        if (year < limits.getMinPublishedYear() || year > limits.getMaxPublishedYear()) {
            throw new ValidationException("Published year must be between "
                    + limits.getMinPublishedYear() + " and " + limits.getMaxPublishedYear());
        }
        if (copies < 0 || copies > limits.getMaxCopies()) {
            throw new ValidationException("Available copies must be between 0 and " + limits.getMaxCopies());
        }

        return new BookEntity(
                UUID.randomUUID().toString(),
                isbn,
                title,
                author,
                year,
                copies,
                Instant.now()
        );
    }

    private void ensureUniqueIsbn(String isbn) {
        if (bookRepository.existsByIsbnIgnoreCase(isbn)) {
            throw new DuplicateResourceException("A book with ISBN '" + isbn + "' already exists");
        }
    }

    private void seedDefaults() {
        Instant now = Instant.now();
        bookRepository.saveAllAndFlush(List.of(
                new BookEntity("book-001", "978-0132350884", "Clean Code", "Robert C. Martin", 2008, 4, now),
                new BookEntity("book-002", "978-0201633610", "Design Patterns", "Erich Gamma et al.", 1994, 2, now),
                new BookEntity("book-003", "978-0134685991", "Effective Java", "Joshua Bloch", 2018, 6, now)
        ));
    }
}
