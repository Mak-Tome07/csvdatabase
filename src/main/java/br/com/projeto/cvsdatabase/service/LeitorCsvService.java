package br.com.projeto.cvsdatabase.service;

import br.com.projeto.cvsdatabase.model.AtaqueCibernetico;
import br.com.projeto.cvsdatabase.service.ResultadoLeituraCsv.ErroLeitura;

import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVRecord;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.Reader;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

@Service
public class LeitorCsvService {

    private static final DateTimeFormatter FORMATO_DATA =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    public ResultadoLeituraCsv lerArquivoComErros(Path caminho)
            throws IOException {

        List<ResultadoLeituraCsv.RegistroConvertido> registrosConvertidos =
                new ArrayList<>();

        List<ErroLeitura> erros = new ArrayList<>();

        CSVFormat formato = CSVFormat.DEFAULT.builder()
                .setHeader()
                .setSkipHeaderRecord(true)
                .setIgnoreEmptyLines(true)
                .setTrim(true)
                .get();

        try (Reader leitor = Files.newBufferedReader(
                    caminho, StandardCharsets.UTF_8);
             CSVParser parser = formato.parse(leitor)) {

            if (parser.getHeaderMap().size() != 25) {
                throw new IOException(
                    "O CSV não possui as 25 colunas esperadas."
                );
            }

            for (CSVRecord registro : parser) {
                try {
                    AtaqueCibernetico ataque =
                            converterRegistro(registro);

                    registrosConvertidos.add(
                            new ResultadoLeituraCsv.RegistroConvertido(
                                    registro.getRecordNumber(),
                                    ataque
                            )
                    );

                } catch (Exception e) {
                    erros.add(new ErroLeitura(
                        registro.getRecordNumber(),
                        e.getMessage()
                    ));
                }
            }
        }

        return new ResultadoLeituraCsv(registrosConvertidos, erros);
    }

    public List<AtaqueCibernetico> lerArquivo(Path caminho)
            throws IOException {
            
        ResultadoLeituraCsv resultado =
                lerArquivoComErros(caminho);
    
        if (!resultado.erros().isEmpty()) {
            throw new IOException(
                    "O CSV contém " + resultado.erros().size()
                    + " erro(s) de conversão."
            );
        }
    
        return resultado.ataques();
    }


    private AtaqueCibernetico converterRegistro(CSVRecord r) {

        return new AtaqueCibernetico(

            LocalDateTime.parse(
                r.get("Timestamp"), FORMATO_DATA
            ),

            obrigatorio(r, "Source IP Address"),
            obrigatorio(r, "Destination IP Address"),

            Integer.valueOf(r.get("Source Port")),
            Integer.valueOf(r.get("Destination Port")),

            obrigatorio(r, "Protocol"),

            Integer.valueOf(r.get("Packet Length")),

            obrigatorio(r, "Packet Type"),
            obrigatorio(r, "Traffic Type"),
            obrigatorio(r, "Payload Data"),

            opcional(r, "Malware Indicators"),

            new BigDecimal(r.get("Anomaly Scores")),

            opcional(r, "Alerts/Warnings"),

            obrigatorio(r, "Attack Type"),
            obrigatorio(r, "Attack Signature"),
            obrigatorio(r, "Action Taken"),
            obrigatorio(r, "Severity Level"),
            obrigatorio(r, "User Information"),
            obrigatorio(r, "Device Information"),
            obrigatorio(r, "Network Segment"),
            obrigatorio(r, "Geo-location Data"),

            opcional(r, "Proxy Information"),
            opcional(r, "Firewall Logs"),
            opcional(r, "IDS/IPS Alerts"),

            obrigatorio(r, "Log Source"),

            calcularHash(r)
        );
    }

    private String obrigatorio(CSVRecord registro, String coluna) {

        String valor = registro.get(coluna).trim();

        if (valor.isEmpty()) {
            throw new IllegalArgumentException(
                "Campo obrigatório vazio: " + coluna
            );
        }

        return valor;
    }

    private String opcional(CSVRecord registro, String coluna) {

        String valor = registro.get(coluna).trim();

        return valor.isEmpty() ? null : valor;
    }

    private String calcularHash(CSVRecord registro) {
    
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
    
            for (int i = 0; i < registro.size(); i++) {
            
                byte[] valor = registro.get(i)
                        .trim()
                        .getBytes(StandardCharsets.UTF_8);
    
                digest.update(valor);
                digest.update((byte) 0);
            }
    
            return HexFormat.of().formatHex(digest.digest());
    
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(
                "Não foi possível calcular o SHA-256.", e
            );
        }
    }
}
