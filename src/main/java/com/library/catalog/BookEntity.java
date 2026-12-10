package com.library.catalog;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import jakarta.persistence.Version;

import java.time.Instant;

@Entity
@Table(
        name = "books",
        uniqueConstraints = @UniqueConstraint(name = "uk_books_isbn", columnNames = "isbn")
)
public class BookEntity {

    @Id
    @Column(length = 64, nullable = false, updatable = false)
    private String id;

    @Column(length = 32, nullable = false)
    private String isbn;

    @Column(length = 256, nullable = false)
    private String title;

    @Column(length = 160, nullable = false)
    private String author;

    @Column(nullable = false)
    private int publishedYear;

    @Column(nullable = false)
    private int availableCopies;

    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    @Version
    private long version;

    protected BookEntity() {
    }

    public BookEntity(
            String id,
            String isbn,
            String title,
            String author,
            int publishedYear,
            int availableCopies,
            Instant createdAt
    ) {
        this.id = id;
        this.isbn = isbn;
        this.title = title;
        this.author = author;
        this.publishedYear = publishedYear;
        this.availableCopies = availableCopies;
        this.createdAt = createdAt;
    }

    public Book toBook() {
        return new Book(id, isbn, title, author, publishedYear, availableCopies, createdAt);
    }

    public String getId() {
        return id;
    }

    public String getIsbn() {
        return isbn;
    }

    public String getTitle() {
        return title;
    }

    public String getAuthor() {
        return author;
    }

    public int getPublishedYear() {
        return publishedYear;
    }

    public int getAvailableCopies() {
        return availableCopies;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
