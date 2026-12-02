package br.com.projeto.cvsdatabase.service;

import br.com.projeto.cvsdatabase.repository.AtaqueCiberneticoRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest
@Transactional
class ImportacaoFluxoCompletoTest {

    private static final String CABECALHO_25_COLUNAS = String.join(",",
            "Timestamp",
            "Source IP Address",
            "Destination IP Address",
            "Source Port",
            "Destination Port",
            "Protocol",
            "Packet Length",
            "Packet Type",
            "Traffic Type",
            "Payload Data",
            "Malware Indicators",
            "Anomaly Scores",
            "Alerts/Warnings",
            "Attack Type",
            "Attack Signature",
            "Action Taken",
            "Severity Level",
            "User Information",
            "Device Information",
            "Network Segment",
            "Geo-location Data",
            "Proxy Information",
            "Firewall Logs",
            "IDS/IPS Alerts",
            "Log Source"
    );

    @Autowired
    private ImportacaoAtaquesService importacaoAtaquesService;

    @Autowired
    private AtaqueCiberneticoRepository repository;

    @TempDir
    Path tempDir;

    private String linhaValida(String timestamp, String srcIp, int dstPort, String anomalyScore, String attackType) {
        return String.join(",",
                timestamp,
                srcIp,
                "10.0.0.5",
                "51234",
                String.valueOf(dstPort),
                "TCP",
                "1200",
                "SYN",
                "External",
                "GET /admin HTTP/1.1",
                "IoC-1",
                anomalyScore,
                "Alert-1",
                attackType,
                "SIG-01",
                "Blocked",
                "High",
                "user=alice",
                "Linux x64",
                "DMZ",
                "BR,Sao Paulo",
                "",
                "FW-DROP",
                "IDS-01",
                "SIEM"
        );
    }

    @Test
    void deveImportarLoteMistoComErrosEValidacoesSemPerderValidos() throws Exception {
        long countInicial = repository.count();

        String linhaValida1 = linhaValida("2026-12-02 01:00:00", "198.51.10.1", 443, "75.50", "DDoS");
        String linhaInvalidaPorta = linhaValida("2026-12-02 01:01:00", "198.51.10.2", 70000, "50.00", "Phishing");
        String linhaErroLeituraData = linhaValida("DATA-INVALIDA", "198.51.10.3", 80, "40.00", "Malware");
        String linhaValida2 = linhaValida("2026-12-02 01:02:00", "198.51.10.4", 22, "91.20", "Intrusion");

        Path csv = tempDir.resolve("lote_misto.csv");
        Files.writeString(csv, String.join("\n",
                CABECALHO_25_COLUNAS,
                linhaValida1,
                linhaInvalidaPorta,
                linhaErroLeituraData,
                linhaValida2
        ), StandardCharsets.UTF_8);

        ResultadoImportacao resultado = importacaoAtaquesService.importar(csv);

        assertEquals(4, resultado.totalRegistros());
        assertEquals(3, resultado.totalConvertidos());
        assertEquals(2, resultado.totalValidados());
        assertEquals(0, resultado.totalDuplicados());
        assertEquals(2, resultado.totalPersistidos());
        assertEquals(2, resultado.erros().size());

        assertTrue(resultado.erros().stream().anyMatch(e -> e.etapa() == ResultadoImportacao.Etapa.LEITURA));
        assertTrue(resultado.erros().stream().anyMatch(e -> e.etapa() == ResultadoImportacao.Etapa.VALIDACAO));
        assertEquals(countInicial + 2, repository.count());
    }

    @Test
    void deveSerIdempotenteAoReimportarMesmoArquivoEDuplicatasInternas() throws Exception {
        long countInicial = repository.count();

        String linha1 = linhaValida("2026-12-02 02:00:00", "203.0.113.10", 443, "88.00", "Phishing");
        String linha2 = linhaValida("2026-12-02 02:05:00", "203.0.113.11", 8080, "65.00", "DDoS");

        Path csv = tempDir.resolve("idempotencia.csv");
        Files.writeString(csv, String.join("\n",
                CABECALHO_25_COLUNAS,
                linha1,
                linha1, // duplicada dentro do próprio arquivo
                linha2
        ), StandardCharsets.UTF_8);

        ResultadoImportacao primeiraExecucao = importacaoAtaquesService.importar(csv);
        assertEquals(3, primeiraExecucao.totalRegistros());
        assertEquals(1, primeiraExecucao.totalDuplicados());
        assertEquals(2, primeiraExecucao.totalPersistidos());
        assertEquals(countInicial + 2, repository.count());

        ResultadoImportacao segundaExecucao = importacaoAtaquesService.importar(csv);
        assertEquals(3, segundaExecucao.totalRegistros());
        assertEquals(3, segundaExecucao.totalDuplicados());
        assertEquals(0, segundaExecucao.totalPersistidos());
        assertTrue(segundaExecucao.erros().isEmpty());
        assertEquals(countInicial + 2, repository.count());
    }

    @Test
    void deveFalharQuandoCsvNaoPossui25Colunas() throws Exception {
        Path csvInvalido = tempDir.resolve("poucas_colunas.csv");
        Files.writeString(csvInvalido, "Timestamp,Source IP Address\n2026-12-02 00:00:00,10.0.0.1\n", StandardCharsets.UTF_8);

        assertThrows(java.io.IOException.class, () -> importacaoAtaquesService.importar(csvInvalido));
        assertFalse(Files.notExists(csvInvalido));
    }
}
