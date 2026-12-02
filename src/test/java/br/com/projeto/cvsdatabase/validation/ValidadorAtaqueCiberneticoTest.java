package br.com.projeto.cvsdatabase.validation;

import br.com.projeto.cvsdatabase.model.AtaqueCibernetico;
import br.com.projeto.cvsdatabase.service.LeitorCsvService;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ValidadorAtaqueCiberneticoTest {

    private final ValidadorAtaqueCibernetico validador =
            new ValidadorAtaqueCibernetico();

    @Test
    void deveValidarOsRegistrosDoCsv() throws IOException {

        LeitorCsvService leitor = new LeitorCsvService();

        List<AtaqueCibernetico> ataques =
                leitor.lerArquivo(Path.of(
                        "dados", "cybersecurity_attacks.csv"
                ));

        for (AtaqueCibernetico ataque : ataques) {
            assertDoesNotThrow(() -> validador.validar(ataque));
        }

        assertEquals(40000, ataques.size());
    }

    @Test
    void deveRejeitarObjetoNulo() {

        assertThrows(
                IllegalArgumentException.class,
                () -> validador.validar(null)
        );
    }

    private AtaqueCibernetico criarAtaqueValido() {

        return new AtaqueCibernetico(
            java.time.LocalDateTime.of(2023, 5, 30, 6, 33, 58),
            "114.109.149.113",
            "101.228.192.255",
            31225,
            17616,
            "ICMP",
            1174,
            "Control",
            "HTTP",
            "Payload de teste",
            null,
            new java.math.BigDecimal("28.67"),
            null,
            "Intrusion",
            "Known Pattern B",
            "Blocked",
            "Medium",
            "Usuario de teste",
            "Dispositivo de teste",
            "Segment A",
            "Localizacao de teste",
            null,
            null,
            null,
            "Firewall",
            "a".repeat(64)
        );
    }

    @Test
    void deveRejeitarCampoObrigatorioVazio() {

        AtaqueCibernetico ataque = criarAtaqueValido();
        ataque.setProtocol(" ");

        assertThrows(
            IllegalArgumentException.class,
            () -> validador.validar(ataque)
        );
    }

    
    @Test
    void deveRejeitarPortasForaDoIntervalo() {

        AtaqueCibernetico ataqueOrigem = criarAtaqueValido();
        ataqueOrigem.setSourcePort(65536);

        assertThrows(
            IllegalArgumentException.class,
            () -> validador.validar(ataqueOrigem)
        );

        AtaqueCibernetico ataqueDestino = criarAtaqueValido();
        ataqueDestino.setDestinationPort(-1);

        assertThrows(
            IllegalArgumentException.class,
            () -> validador.validar(ataqueDestino)
        );
    }

    @Test
    void deveRejeitarTamanhoDePacoteNegativo() {

        AtaqueCibernetico ataque = criarAtaqueValido();
        ataque.setPacketLength(-1);

        assertThrows(
            IllegalArgumentException.class,
            () -> validador.validar(ataque)
        );
    }

    
    @Test
    void deveRejeitarPontuacaoForaDoIntervalo() {

        AtaqueCibernetico ataqueNegativo = criarAtaqueValido();
        ataqueNegativo.setAnomalyScore(
            new java.math.BigDecimal("-1")
        );

        assertThrows(
            IllegalArgumentException.class,
            () -> validador.validar(ataqueNegativo)
        );

        AtaqueCibernetico ataqueAcimaDoLimite = criarAtaqueValido();
        ataqueAcimaDoLimite.setAnomalyScore(
            new java.math.BigDecimal("100.01")
        );

        assertThrows(
            IllegalArgumentException.class,
            () -> validador.validar(ataqueAcimaDoLimite)
        );
    }

    @Test
    void deveRejeitarHashVazio() {

        AtaqueCibernetico ataque = criarAtaqueValido();
        ataque.setHashRegistro("");

        assertThrows(
            IllegalArgumentException.class,
            () -> validador.validar(ataque)
        );
    }

}