package br.com.projeto.cvsdatabase.repository;

import br.com.projeto.cvsdatabase.model.AtaqueCibernetico;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface AtaqueCiberneticoRepository
        extends JpaRepository<AtaqueCibernetico, Long> {

    List<AtaqueCibernetico> findByHashRegistroIn(
            List<String> hashes
    );

    Page<AtaqueCibernetico> findByAttackTypeIgnoreCase(
            String attackType,
            Pageable pageable
    );

    Page<AtaqueCibernetico> findBySeverityLevelIgnoreCase(
            String severityLevel,
            Pageable pageable
    );

    Page<AtaqueCibernetico> findByAttackTypeIgnoreCaseAndSeverityLevelIgnoreCase(
            String attackType,
            String severityLevel,
            Pageable pageable
    );
}
