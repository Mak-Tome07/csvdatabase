package br.com.projeto.cvsdatabase.controller;

import br.com.projeto.cvsdatabase.model.AtaqueCibernetico;
import br.com.projeto.cvsdatabase.repository.AtaqueCiberneticoRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.web.PageableDefault;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/ataques")
public class AtaqueCiberneticoController {

    private final AtaqueCiberneticoRepository repository;

    public AtaqueCiberneticoController(AtaqueCiberneticoRepository repository) {
        this.repository = repository;
    }

    @GetMapping
    public Page<AtaqueCibernetico> listar(
            @RequestParam(required = false) String tipoAtaque,
            @RequestParam(required = false) String nivelGravidade,
            @PageableDefault(size = 20) Pageable pageable) {

        if (tipoAtaque != null && !tipoAtaque.isBlank()
                && nivelGravidade != null && !nivelGravidade.isBlank()) {
            return repository.findByAttackTypeIgnoreCaseAndSeverityLevelIgnoreCase(
                    tipoAtaque.trim(), nivelGravidade.trim(), pageable);
        }

        if (tipoAtaque != null && !tipoAtaque.isBlank()) {
            return repository.findByAttackTypeIgnoreCase(tipoAtaque.trim(), pageable);
        }

        if (nivelGravidade != null && !nivelGravidade.isBlank()) {
            return repository.findBySeverityLevelIgnoreCase(nivelGravidade.trim(), pageable);
        }

        return repository.findAll(pageable);
    }

    @GetMapping("/")
    public ResponseEntity<Map<String, Object>> raiz() {
        return ResponseEntity.ok(Map.of(
                "aplicacao", "cvsdatabase",
                "status", "ok",
                "endpoints", List.of(
                        "/api/ataques",
                        "/api/ataques/{id}"
                )
        ));
    }

    @GetMapping("/{id}")
    public ResponseEntity<AtaqueCibernetico> buscarPorId(@PathVariable Long id) {
        return repository.findById(id)
                .map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }
}
