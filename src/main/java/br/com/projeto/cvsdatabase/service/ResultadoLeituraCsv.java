package br.com.projeto.cvsdatabase.service;

import java.util.List;
import br.com.projeto.cvsdatabase.model.AtaqueCibernetico;

public record ResultadoLeituraCsv(
        List<RegistroConvertido> registrosConvertidos,
        List<ErroLeitura> erros) {

    public ResultadoLeituraCsv {
        registrosConvertidos = List.copyOf(registrosConvertidos);
        erros = List.copyOf(erros);
    }

    // Mantém compatibilidade com os testes e usos atuais de ataques().
    public List<AtaqueCibernetico> ataques() {
        return registrosConvertidos.stream()
                .map(RegistroConvertido::ataque)
                .toList();
    }

    public record RegistroConvertido(
            long numeroRegistro,
            AtaqueCibernetico ataque) {
    }

    public record ErroLeitura(
            long numeroRegistro,
            String mensagem) {
    }
}
