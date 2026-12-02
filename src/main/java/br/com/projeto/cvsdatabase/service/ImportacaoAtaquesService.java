package br.com.projeto.cvsdatabase.service;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Set;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import br.com.projeto.cvsdatabase.model.AtaqueCibernetico;
import br.com.projeto.cvsdatabase.repository.AtaqueCiberneticoRepository;
import br.com.projeto.cvsdatabase.validation.ValidadorAtaqueCibernetico;

@Service
public class ImportacaoAtaquesService {

    private static final int TAMANHO_LOTE_HASH = 500;

    private final LeitorCsvService leitorCsvService;
    private final ValidadorAtaqueCibernetico validador;
    private final AtaqueCiberneticoRepository repository;

    public ImportacaoAtaquesService(
            LeitorCsvService leitorCsvService,
            ValidadorAtaqueCibernetico validador,
            AtaqueCiberneticoRepository repository) {

        this.leitorCsvService = leitorCsvService;
        this.validador = validador;
        this.repository = repository;
    }

    @Transactional
    public ResultadoImportacao importar(Path caminho) throws IOException {

        ResultadoLeituraCsv leitura =
                leitorCsvService.lerArquivoComErros(caminho);

        List<ResultadoImportacao.ErroImportacao> erros =
                new ArrayList<>();

        // Registra os erros encontrados durante a conversão.
        for (ResultadoLeituraCsv.ErroLeitura erro : leitura.erros()) {
            erros.add(new ResultadoImportacao.ErroImportacao(
                    erro.numeroRegistro(),
                    ResultadoImportacao.Etapa.LEITURA,
                    erro.mensagem()
            ));
        }

        List<AtaqueCibernetico> ataquesValidos = new ArrayList<>();

        // Valida os registros que foram convertidos corretamente.
        for (ResultadoLeituraCsv.RegistroConvertido registro
                : leitura.registrosConvertidos()) {

            try {
                validador.validar(registro.ataque());
                ataquesValidos.add(registro.ataque());

            } catch (IllegalArgumentException e) {
                erros.add(new ResultadoImportacao.ErroImportacao(
                        registro.numeroRegistro(),
                        ResultadoImportacao.Etapa.VALIDACAO,
                        e.getMessage()
                ));
            }
        }

        // Reúne os hashes dos registros que passaram pela validação.
        Set<String> hashesValidos = new HashSet<>();

        for (AtaqueCibernetico ataque : ataquesValidos) {
            hashesValidos.add(ataque.getHashRegistro());
        }

        // Consulta o banco em lotes para identificar registros já cadastrados.
        Set<String> hashesExistentes = buscarHashesExistentesEmLotes(
                new ArrayList<>(hashesValidos)
        );

        // Separa os registros novos dos duplicados.
        Set<String> hashesVistosNoArquivo = new HashSet<>();
        List<AtaqueCibernetico> ataquesNovos = new ArrayList<>();

        int totalDuplicados = 0;

        for (AtaqueCibernetico ataque : ataquesValidos) {
            String hash = ataque.getHashRegistro();

            boolean jaExisteNoBanco = hashesExistentes.contains(hash);
            boolean repetidoNoArquivo = !hashesVistosNoArquivo.add(hash);

            if (jaExisteNoBanco || repetidoNoArquivo) {
                totalDuplicados++;
            } else {
                ataquesNovos.add(ataque);
            }
        }

        // Persiste somente os registros inéditos.
        List<AtaqueCibernetico> salvos = repository.saveAll(ataquesNovos);

        return new ResultadoImportacao(
                leitura.registrosConvertidos().size() + leitura.erros().size(),
                leitura.registrosConvertidos().size(),
                ataquesValidos.size(),
                totalDuplicados,
                salvos.size(),
                erros
        );
    }

    private Set<String> buscarHashesExistentesEmLotes(List<String> hashes) {
        Set<String> existentes = new HashSet<>();

        for (int i = 0; i < hashes.size(); i += TAMANHO_LOTE_HASH) {
            int fim = Math.min(i + TAMANHO_LOTE_HASH, hashes.size());
            List<String> sublista = hashes.subList(i, fim);

            List<AtaqueCibernetico> encontrados =
                    repository.findByHashRegistroIn(sublista);

            for (AtaqueCibernetico registro : encontrados) {
                existentes.add(registro.getHashRegistro());
            }
        }

        return existentes;
    }
}
