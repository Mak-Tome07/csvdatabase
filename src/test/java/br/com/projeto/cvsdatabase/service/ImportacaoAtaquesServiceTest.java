package br.com.projeto.cvsdatabase.service;

import br.com.projeto.cvsdatabase.model.AtaqueCibernetico;
import br.com.projeto.cvsdatabase.repository.AtaqueCiberneticoRepository;
import br.com.projeto.cvsdatabase.validation.ValidadorAtaqueCibernetico;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class ImportacaoAtaquesServiceTest {

    @Mock
    private AtaqueCiberneticoRepository repository;

    private ImportacaoAtaquesService service;

    @BeforeEach
    void setUp() {
        LeitorCsvService leitor = new LeitorCsvService();
        ValidadorAtaqueCibernetico validador = new ValidadorAtaqueCibernetico();
        service = new ImportacaoAtaquesService(leitor, validador, repository);
    }

    private static final String CABECALHO =
            "Timestamp,Source IP Address,Destination IP Address,"
            + "Source Port,Destination Port,Protocol,Packet Length,"
            + "Packet Type,Traffic Type,Payload Data,Malware Indicators,"
            + "Anomaly Scores,Alerts/Warnings,Attack Type,"
            + "Attack Signature,Action Taken,Severity Level,"
            + "User Information,Device Information,Network Segment,"
            + "Geo-location Data,Proxy Information,Firewall Logs,"
            + "IDS/IPS Alerts,Log Source";

    private static final String LINHA_VALIDA_1 =
            "2023-05-30 06:33:58,103.216.15.12,84.9.164.252,"
            + "31225,17616,ICMP,503,Data,HTTP,Payload 1,,28.67,,"
            + "Malware,Known Pattern B,Logged,Low,User 1,Device 1,"
            + "Segment A,Location 1,,,,Firewall";

    private static final String LINHA_VALIDA_2 =
            "2023-05-31 10:15:00,192.168.1.10,10.0.0.5,"
            + "443,8080,TCP,1200,Control,Web,Payload 2,,75.00,,"
            + "DDoS,Known Pattern A,Blocked,High,User 2,Device 2,"
            + "Segment B,Location 2,,,,IDS";

    @Test
    void deveImportarNovosERegistrarDuplicadosNoArquivoEComErros(@TempDir Path tempDir)
            throws IOException {

        Path csv = tempDir.resolve("misto.csv");

        String linhaErroLeitura =
                "DATA_INVALIDA,103.216.15.12,84.9.164.252,"
                + "31225,17616,ICMP,503,Data,HTTP,Payload,,28.67,,"
                + "Malware,Known Pattern B,Logged,Low,User 1,Device 1,"
                + "Segment A,Location 1,,,,Firewall";

        // Porta inválida (70000) passa na leitura, mas falha na validação.
        String linhaErroValidacao =
                "2023-06-01 12:00:00,10.1.1.1,10.1.1.2,"
                + "70000,443,TCP,500,Data,HTTP,Payload,,50.00,,"
                + "Intrusion,Known Pattern A,Blocked,Medium,User 3,Device 3,"
                + "Segment C,Location 3,,,,Firewall";

        // LINHA_VALIDA_1 aparece duas vezes no mesmo CSV.
        String conteudo = String.join("\n",
                CABECALHO,
                linhaErroLeitura,
                LINHA_VALIDA_1,
                linhaErroValidacao,
                LINHA_VALIDA_2,
                LINHA_VALIDA_1
        );

        Files.writeString(csv, conteudo);

        when(repository.findByHashRegistroIn(anyList())).thenReturn(List.of());
        when(repository.saveAll(anyList())).thenAnswer(invocation -> invocation.getArgument(0));

        ResultadoImportacao resultado = service.importar(csv);

        assertEquals(5, resultado.totalRegistros());
        assertEquals(4, resultado.totalConvertidos());
        assertEquals(3, resultado.totalValidados());
        assertEquals(1, resultado.totalDuplicados());
        assertEquals(2, resultado.totalPersistidos());
        assertEquals(2, resultado.erros().size());

        assertEquals(ResultadoImportacao.Etapa.LEITURA, resultado.erros().get(0).etapa());
        assertEquals(1L, resultado.erros().get(0).numeroRegistro());

        assertEquals(ResultadoImportacao.Etapa.VALIDACAO, resultado.erros().get(1).etapa());
        assertEquals(3L, resultado.erros().get(1).numeroRegistro());
    }

    @Test
    void deveIgnorarRegistrosJaExistentesNoBancoParaGarantirIdempotencia(@TempDir Path tempDir)
            throws IOException {

        Path csv = tempDir.resolve("idempotencia.csv");
        Files.writeString(csv, String.join("\n", CABECALHO, LINHA_VALIDA_1, LINHA_VALIDA_2));

        // Simula que LINHA_VALIDA_1 já existe no banco.
        LeitorCsvService leitorAuxiliar = new LeitorCsvService();
        AtaqueCibernetico existenteNoBanco = leitorAuxiliar.lerArquivo(csv).get(0);

        when(repository.findByHashRegistroIn(anyList())).thenReturn(List.of(existenteNoBanco));
        when(repository.saveAll(anyList())).thenAnswer(invocation -> invocation.getArgument(0));

        ResultadoImportacao resultado = service.importar(csv);

        assertEquals(2, resultado.totalRegistros());
        assertEquals(2, resultado.totalConvertidos());
        assertEquals(2, resultado.totalValidados());
        assertEquals(1, resultado.totalDuplicados());
        assertEquals(1, resultado.totalPersistidos());
        assertTrue(resultado.erros().isEmpty());
    }
}
