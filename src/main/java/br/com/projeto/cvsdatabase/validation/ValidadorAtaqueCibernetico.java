package br.com.projeto.cvsdatabase.validation;

import java.math.BigDecimal;

import br.com.projeto.cvsdatabase.model.AtaqueCibernetico;

import org.springframework.stereotype.Component;

@Component
public class ValidadorAtaqueCibernetico
        extends ValidadorAbstrato<AtaqueCibernetico> {

    private void exigirTextoObrigatorio(String valor, String campo) {
        exigir(
            valor != null && !valor.isBlank(),
            "O campo " + campo + " é obrigatório."
        );
    }

    @Override
    public void validar(AtaqueCibernetico ataque) {

        exigir(ataque != null,
                "O objeto de ataque não pode ser nulo.");

        // Data e horário
        exigir(ataque.getTimestamp() != null,
                "O timestamp não pode ser nulo.");

        // Endereços IP
        exigirTextoObrigatorio(
            ataque.getSourceIpAddress(), "Source IP Address"
        );

        exigirTextoObrigatorio(
            ataque.getDestinationIpAddress(), "Destination IP Address"
        );

        // Portas de origem e destino
        exigir(ataque.getSourcePort() != null
                && ataque.getSourcePort() >= 0
                && ataque.getSourcePort() <= 65535,
                "Porta de origem inválida.");

        exigir(ataque.getDestinationPort() != null
                && ataque.getDestinationPort() >= 0
                && ataque.getDestinationPort() <= 65535,
                "Porta de destino inválida.");

        // Informações do pacote
        exigirTextoObrigatorio(ataque.getProtocol(), "Protocol");

        exigir(ataque.getPacketLength() != null
                && ataque.getPacketLength() >= 0,
                "O tamanho do pacote não pode ser negativo.");

        exigirTextoObrigatorio(ataque.getPacketType(), "Packet Type");
        exigirTextoObrigatorio(ataque.getTrafficType(), "Traffic Type");
        exigirTextoObrigatorio(ataque.getPayloadData(), "Payload Data");

        // Pontuação de anomalia
        exigir(ataque.getAnomalyScore() != null
                && ataque.getAnomalyScore().compareTo(BigDecimal.ZERO) >= 0
                && ataque.getAnomalyScore().compareTo(
                    BigDecimal.valueOf(100)) <= 0,
                "A pontuação de anomalia deve estar entre 0 e 100.");

        // Informações do ataque
        exigirTextoObrigatorio(ataque.getAttackType(), "Attack Type");
        exigirTextoObrigatorio(ataque.getAttackSignature(), "Attack Signature");
        exigirTextoObrigatorio(ataque.getActionTaken(), "Action Taken");
        exigirTextoObrigatorio(ataque.getSeverityLevel(), "Severity Level");

        // Informações adicionais
        exigirTextoObrigatorio(ataque.getUserInformation(), "User Information");
        exigirTextoObrigatorio(ataque.getDeviceInformation(), "Device Information");
        exigirTextoObrigatorio(ataque.getNetworkSegment(), "Network Segment");
        exigirTextoObrigatorio(ataque.getGeoLocationData(), "Geo-location Data");
        exigirTextoObrigatorio(ataque.getLogSource(), "Log Source");

        // Identificador para controle de duplicidades
        exigirTextoObrigatorio(ataque.getHashRegistro(), "Hash Registro");
    }
}
