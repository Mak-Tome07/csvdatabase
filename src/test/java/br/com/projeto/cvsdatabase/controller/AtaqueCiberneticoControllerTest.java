package br.com.projeto.cvsdatabase.controller;

import br.com.projeto.cvsdatabase.model.AtaqueCibernetico;
import br.com.projeto.cvsdatabase.repository.AtaqueCiberneticoRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.math.BigDecimal;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(AtaqueCiberneticoController.class)
class AtaqueCiberneticoControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private AtaqueCiberneticoRepository repository;

    private AtaqueCibernetico criarAtaque(String attackType, String severityLevel) {
        return new AtaqueCibernetico(
                LocalDateTime.of(2026, 12, 2, 0, 3, 0),
                "198.51.100.42",
                "10.0.15.8",
                51422,
                443,
                "TCP",
                1420,
                "SYN",
                "External",
                "GET /login HTTP/1.1",
                "IoC-Malware-88",
                new BigDecimal("87.45"),
                "Suspicious TLS handshake",
                attackType,
                "SIG-PHISH-004",
                "Blocked",
                severityLevel,
                "user=j.silva;dept=finance",
                "Windows 11; Chrome 131; Host=FIN-WS-12",
                "DMZ-External",
                "BR,Sao Paulo,-23.5505,-46.6333",
                "172.16.0.2",
                "FW-DENY-443",
                "IDS-ALERT-902",
                "SIEM-Collector",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    @Test
    void deveListarSemFiltrosComPaginacaoPadrao() throws Exception {
        AtaqueCibernetico ataque = criarAtaque("Phishing", "High");
        Page<AtaqueCibernetico> pagina = new PageImpl<>(List.of(ataque), PageRequest.of(0, 20), 1);
        when(repository.findAll(any(Pageable.class))).thenReturn(pagina);

        mockMvc.perform(get("/api/ataques"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].sourceIpAddress").value("198.51.100.42"))
                .andExpect(jsonPath("$.content[0].destinationIpAddress").value("10.0.15.8"))
                .andExpect(jsonPath("$.content[0].protocol").value("TCP"))
                .andExpect(jsonPath("$.content[0].attackType").value("Phishing"))
                .andExpect(jsonPath("$.content[0].severityLevel").value("High"))
                .andExpect(jsonPath("$.content[0].anomalyScore").value(87.45))
                .andExpect(jsonPath("$.totalElements").value(1));

        verify(repository).findAll(any(Pageable.class));
        verify(repository, never()).findByAttackTypeIgnoreCase(any(), any());
        verify(repository, never()).findBySeverityLevelIgnoreCase(any(), any());
        verify(repository, never()).findByAttackTypeIgnoreCaseAndSeverityLevelIgnoreCase(any(), any(), any());
    }

    @Test
    void deveIgnorarParametrosEmBrancoEBuscarTodos() throws Exception {
        Page<AtaqueCibernetico> pagina = new PageImpl<>(List.of(criarAtaque("DDoS", "Critical")));
        when(repository.findAll(any(Pageable.class))).thenReturn(pagina);

        mockMvc.perform(get("/api/ataques")
                        .param("tipoAtaque", "   ")
                        .param("nivelGravidade", ""))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].attackType").value("DDoS"));

        verify(repository).findAll(any(Pageable.class));
    }

    @Test
    void deveFiltrarApenasPorTipoAtaqueComTrim() throws Exception {
        AtaqueCibernetico ataque = criarAtaque("Malware", "Medium");
        Page<AtaqueCibernetico> pagina = new PageImpl<>(List.of(ataque));
        when(repository.findByAttackTypeIgnoreCase(eq("Malware"), any(Pageable.class)))
                .thenReturn(pagina);

        mockMvc.perform(get("/api/ataques")
                        .param("tipoAtaque", "  Malware  "))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].attackType").value("Malware"))
                .andExpect(jsonPath("$.content[0].severityLevel").value("Medium"));

        verify(repository).findByAttackTypeIgnoreCase(eq("Malware"), any(Pageable.class));
        verify(repository, never()).findAll(any(Pageable.class));
        verify(repository, never()).findBySeverityLevelIgnoreCase(any(), any());
        verify(repository, never()).findByAttackTypeIgnoreCaseAndSeverityLevelIgnoreCase(any(), any(), any());
    }

    @Test
    void deveFiltrarApenasPorNivelGravidadeComTrim() throws Exception {
        AtaqueCibernetico ataque = criarAtaque("Intrusion", "Critical");
        Page<AtaqueCibernetico> pagina = new PageImpl<>(List.of(ataque));
        when(repository.findBySeverityLevelIgnoreCase(eq("Critical"), any(Pageable.class)))
                .thenReturn(pagina);

        mockMvc.perform(get("/api/ataques")
                        .param("nivelGravidade", "  Critical  "))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].severityLevel").value("Critical"));

        verify(repository).findBySeverityLevelIgnoreCase(eq("Critical"), any(Pageable.class));
        verify(repository, never()).findAll(any(Pageable.class));
        verify(repository, never()).findByAttackTypeIgnoreCase(any(), any());
        verify(repository, never()).findByAttackTypeIgnoreCaseAndSeverityLevelIgnoreCase(any(), any(), any());
    }

    @Test
    void deveFiltrarPorTipoENivelComTrimQuandoAmbosPreenchidos() throws Exception {
        AtaqueCibernetico ataque = criarAtaque("Phishing", "High");
        Page<AtaqueCibernetico> pagina = new PageImpl<>(List.of(ataque));
        when(repository.findByAttackTypeIgnoreCaseAndSeverityLevelIgnoreCase(
                eq("Phishing"), eq("High"), any(Pageable.class)))
                .thenReturn(pagina);

        mockMvc.perform(get("/api/ataques")
                        .param("tipoAtaque", "  Phishing  ")
                        .param("nivelGravidade", "  High  "))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[0].attackType").value("Phishing"))
                .andExpect(jsonPath("$.content[0].severityLevel").value("High"));

        verify(repository).findByAttackTypeIgnoreCaseAndSeverityLevelIgnoreCase(
                eq("Phishing"), eq("High"), any(Pageable.class));
    }

    @Test
    void deveRetornarStatusDaRaiz() throws Exception {
        mockMvc.perform(get("/api/ataques/"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.aplicacao").value("cvsdatabase"))
                .andExpect(jsonPath("$.status").value("ok"))
                .andExpect(jsonPath("$.endpoints[0]").value("/api/ataques"))
                .andExpect(jsonPath("$.endpoints[1]").value("/api/ataques/{id}"));
    }

    @Test
    void deveRetornarAtaqueQuandoIdExistir() throws Exception {
        AtaqueCibernetico ataque = criarAtaque("Phishing", "High");
        when(repository.findById(1L)).thenReturn(Optional.of(ataque));

        mockMvc.perform(get("/api/ataques/1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.protocol").value("TCP"))
                .andExpect(jsonPath("$.packetLength").value(1420))
                .andExpect(jsonPath("$.actionTaken").value("Blocked"))
                .andExpect(jsonPath("$.logSource").value("SIEM-Collector"));
    }

    @Test
    void deveRetornar404QuandoIdNaoExistir() throws Exception {
        when(repository.findById(999L)).thenReturn(Optional.empty());

        mockMvc.perform(get("/api/ataques/999"))
                .andExpect(status().isNotFound());
    }
}
