package br.com.projeto.cvsdatabase.service;

import br.com.projeto.cvsdatabase.model.AtaqueCibernetico;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

import java.nio.file.Files;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

class LeitorCsvServiceTest {

    @Test
    void deveLerOs40000RegistrosDoCsv() throws IOException {

        LeitorCsvService leitor = new LeitorCsvService();

        Path caminho = Path.of(
            "dados", "cybersecurity_attacks.csv"
        );

        List<AtaqueCibernetico> ataques =
            leitor.lerArquivo(caminho);

        assertEquals(40000, ataques.size());

        assertNotNull(ataques.get(0).getTimestamp());

        assertEquals(
            "103.216.15.12",
            ataques.get(0).getSourceIpAddress()
        );

        assertEquals(
            "84.9.164.252",
            ataques.get(0).getDestinationIpAddress()
        );

        assertNull(ataques.get(0).getAlertsWarnings());
    }

    @Test
    void deveContinuarLeituraQuandoEncontrarRegistroInvalido(
            @TempDir Path pastaTemporaria
    ) throws IOException {
    
        LeitorCsvService leitor = new LeitorCsvService();
    
        Path arquivoCsv = pastaTemporaria.resolve("teste.csv");
    
        String cabecalho =
            "Timestamp,Source IP Address,Destination IP Address,"
            + "Source Port,Destination Port,Protocol,Packet Length,"
            + "Packet Type,Traffic Type,Payload Data,Malware Indicators,"
            + "Anomaly Scores,Alerts/Warnings,Attack Type,"
            + "Attack Signature,Action Taken,Severity Level,"
            + "User Information,Device Information,Network Segment,"
            + "Geo-location Data,Proxy Information,Firewall Logs,"
            + "IDS/IPS Alerts,Log Source";
    
        String linhaInvalida =
            "DATA_INVALIDA,103.216.15.12,84.9.164.252,"
            + "1234,443,TCP,512,Data,Web,Payload,,25.5,,"
            + "DDoS,Sig-1,Blocked,High,user-1,device-1,"
            + "segment-1,location-1,,,IDS,Firewall";
    
        String linhaValida =
            "2023-05-30 06:33:58,103.216.15.12,84.9.164.252,"
            + "1234,443,TCP,512,Data,Web,Payload,,25.5,,"
            + "DDoS,Sig-1,Blocked,High,user-1,device-1,"
            + "segment-1,location-1,,,IDS,Firewall";
    
        Files.writeString(
            arquivoCsv,
            cabecalho + "\n" + linhaInvalida + "\n" + linhaValida
        );
    
        ResultadoLeituraCsv resultado =
            leitor.lerArquivoComErros(arquivoCsv);
    
        assertEquals(1, resultado.ataques().size());
        assertEquals(1, resultado.erros().size());
    
        assertEquals(
            "103.216.15.12",
            resultado.ataques().get(0).getSourceIpAddress()
        );
    
        assertEquals(
            1,
            resultado.erros().get(0).numeroRegistro()
        );
    
        assertNotNull(resultado.erros().get(0).mensagem());
    }
}