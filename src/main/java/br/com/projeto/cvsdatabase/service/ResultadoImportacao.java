package br.com.projeto.cvsdatabase.service;

import java.util.List;

public record ResultadoImportacao(
        int totalRegistros,
        int totalConvertidos,
        int totalValidados,
        int totalDuplicados,
        int totalPersistidos,
        List<ErroImportacao> erros) {

    public ResultadoImportacao {
        erros = List.copyOf(erros);
    }

    public record ErroImportacao(
            long numeroRegistro,
            Etapa etapa,
            String mensagem) {
    }

    public enum Etapa {
        LEITURA,
        VALIDACAO,
        PERSISTENCIA
    }
}
