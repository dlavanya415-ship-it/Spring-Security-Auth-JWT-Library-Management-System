package com.library.catalog;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface BookRepository extends JpaRepository<BookEntity, String> {

    boolean existsByIsbnIgnoreCase(String isbn);

    @Query("SELECT b FROM BookEntity b ORDER BY b.createdAt ASC, b.title ASC")
    List<BookEntity> findAllOrdered();

    @Query("""
            SELECT b FROM BookEntity b
            WHERE LOWER(b.title) LIKE LOWER(CONCAT('%', :query, '%'))
               OR LOWER(b.author) LIKE LOWER(CONCAT('%', :query, '%'))
               OR LOWER(b.isbn) LIKE LOWER(CONCAT('%', :query, '%'))
            ORDER BY b.createdAt ASC, b.title ASC
            """)
    List<BookEntity> searchOrdered(@Param("query") String query);
}
