package br.com.projeto.cvsdatabase.service;

import java.nio.file.Path;
import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

@Component
@Profile("importacao")
public class ImportacaoInicialRunner implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(ImportacaoInicialRunner.class);
    private static final int LIMITE_ERROS_NO_LOG = 50;

    private final ImportacaoAtaquesService importacaoService;
    private final Path caminhoArquivo;

    public ImportacaoInicialRunner(
            ImportacaoAtaquesService importacaoService,
            @Value("${app.importacao.arquivo:dados/cybersecurity_attacks.csv}") Path caminhoArquivo) {
        this.importacaoService = importacaoService;
        this.caminhoArquivo = caminhoArquivo;
    }

    @Override
    public void run(String... args) throws Exception {
        log.info("Iniciando importação do CSV em: {}", caminhoArquivo.toAbsolutePath());

        ResultadoImportacao resultado = importacaoService.importar(caminhoArquivo);

        log.info("Total de registros: {}", resultado.totalRegistros());
        log.info("Registros convertidos: {}", resultado.totalConvertidos());
        log.info("Registros validados: {}", resultado.totalValidados());
        log.info("Registros duplicados: {}", resultado.totalDuplicados());
        log.info("Registros persistidos: {}", resultado.totalPersistidos());
        log.info("Total de erros: {}", resultado.erros().size());

        registrarErrosNoLog(resultado.erros());
    }

    private void registrarErrosNoLog(List<ResultadoImportacao.ErroImportacao> erros) {
        if (erros.isEmpty()) {
            return;
        }

        int exibidos = Math.min(erros.size(), LIMITE_ERROS_NO_LOG);
        log.warn("Detalhes dos erros encontrados (exibindo {} de {}):", exibidos, erros.size());

        for (int i = 0; i < exibidos; i++) {
            ResultadoImportacao.ErroImportacao erro = erros.get(i);
            log.warn(
                    "Registro {} | Etapa {} | {}",
                    erro.numeroRegistro(),
                    erro.etapa(),
                    erro.mensagem()
            );
        }

        if (erros.size() > LIMITE_ERROS_NO_LOG) {
            log.warn(
                    "Mais {} erro(s) omitido(s) no log para evitar excesso de saída.",
                    erros.size() - LIMITE_ERROS_NO_LOG
            );
        }
    }
}
