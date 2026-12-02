package br.com.projeto.cvsdatabase.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;

import java.math.BigDecimal;
import java.time.LocalDateTime;

@Entity
@Table(
    name = "ataques_ciberneticos",
    uniqueConstraints = @UniqueConstraint(
        name = "uk_ataques_hash_registro",
        columnNames = "hash_registro"
    )
)
public class AtaqueCibernetico {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "data_hora", nullable = false)
    private LocalDateTime timestamp;

    @Column(name = "ip_origem", nullable = false, length = 45)
    private String sourceIpAddress;

    @Column(name = "ip_destino", nullable = false, length = 45)
    private String destinationIpAddress;

    @Column(name = "porta_origem", nullable = false)
    private Integer sourcePort;

    @Column(name = "porta_destino", nullable = false)
    private Integer destinationPort;

    @Column(name = "protocolo", nullable = false, length = 10)
    private String protocol;

    @Column(name = "tamanho_pacote", nullable = false)
    private Integer packetLength;

    @Column(name = "tipo_pacote", nullable = false, length = 20)
    private String packetType;

    @Column(name = "tipo_trafego", nullable = false, length = 20)
    private String trafficType;

    @Column(name = "dados_payload", nullable = false, length = 255)
    private String payloadData;

    @Column(name = "indicadores_malware", nullable = true, length = 50)
    private String malwareIndicators;

    @Column(name = "pontuacao_anomalia", nullable = false, precision = 5, scale = 2)
    private BigDecimal anomalyScore;

    @Column(name = "alertas_avisos", nullable = true, length = 50)
    private String alertsWarnings;

    @Column(name = "tipo_ataque", nullable = false, length = 30)
    private String attackType;

    @Column(name = "assinatura_ataque", nullable = false, length = 50)
    private String attackSignature;

    @Column(name = "acao_tomada", nullable = false, length = 20)
    private String actionTaken;

    @Column(name = "nivel_gravidade", nullable = false, length = 20)
    private String severityLevel;

    @Column(name = "informacoes_usuario", nullable = false, length = 100)
    private String userInformation;

    @Column(name = "informacoes_dispositivo", nullable = false, length = 255)
    private String deviceInformation;

    @Column(name = "segmento_rede", nullable = false, length = 20)
    private String networkSegment;

    @Column(name = "dados_geolocalizacao", nullable = false, length = 100)
    private String geoLocationData;

    @Column(name = "informacoes_proxy", nullable = true, length = 45)
    private String proxyInformation;

    @Column(name = "logs_firewall", nullable = true, length = 50)
    private String firewallLogs;

    @Column(name = "alertas_ids_ips", nullable = true, length = 50)
    private String idsIpsAlerts;

    @Column(name = "origem_log", nullable = false, length = 20)
    private String logSource;

    // SHA-256 do conteudo original do registro; permite evitar reimportacoes duplicadas.
    @Column(name = "hash_registro", nullable = false, length = 64)
    private String hashRegistro;

    // Construtor exigido pelo JPA.
    public AtaqueCibernetico() {
    }

    // Construtor utilizado pelo processo de importacao do CSV.
    public AtaqueCibernetico(
        LocalDateTime timestamp,
        String sourceIpAddress,
        String destinationIpAddress,
        Integer sourcePort,
        Integer destinationPort,
        String protocol,
        Integer packetLength,
        String packetType,
        String trafficType,
        String payloadData,
        String malwareIndicators,
        BigDecimal anomalyScore,
        String alertsWarnings,
        String attackType,
        String attackSignature,
        String actionTaken,
        String severityLevel,
        String userInformation,
        String deviceInformation,
        String networkSegment,
        String geoLocationData,
        String proxyInformation,
        String firewallLogs,
        String idsIpsAlerts,
        String logSource,
        String hashRegistro
    ) {
        this.timestamp = timestamp;
        this.sourceIpAddress = sourceIpAddress;
        this.destinationIpAddress = destinationIpAddress;
        this.sourcePort = sourcePort;
        this.destinationPort = destinationPort;
        this.protocol = protocol;
        this.packetLength = packetLength;
        this.packetType = packetType;
        this.trafficType = trafficType;
        this.payloadData = payloadData;
        this.malwareIndicators = malwareIndicators;
        this.anomalyScore = anomalyScore;
        this.alertsWarnings = alertsWarnings;
        this.attackType = attackType;
        this.attackSignature = attackSignature;
        this.actionTaken = actionTaken;
        this.severityLevel = severityLevel;
        this.userInformation = userInformation;
        this.deviceInformation = deviceInformation;
        this.networkSegment = networkSegment;
        this.geoLocationData = geoLocationData;
        this.proxyInformation = proxyInformation;
        this.firewallLogs = firewallLogs;
        this.idsIpsAlerts = idsIpsAlerts;
        this.logSource = logSource;
        this.hashRegistro = hashRegistro;
    }

    public Long getId() {
        return id;
    }

    public LocalDateTime getTimestamp() {
        return timestamp;
    }

    public void setTimestamp(LocalDateTime timestamp) {
        this.timestamp = timestamp;
    }

    public String getSourceIpAddress() {
        return sourceIpAddress;
    }

    public void setSourceIpAddress(String sourceIpAddress) {
        this.sourceIpAddress = sourceIpAddress;
    }

    public String getDestinationIpAddress() {
        return destinationIpAddress;
    }

    public void setDestinationIpAddress(String destinationIpAddress) {
        this.destinationIpAddress = destinationIpAddress;
    }

    public Integer getSourcePort() {
        return sourcePort;
    }

    public void setSourcePort(Integer sourcePort) {
        this.sourcePort = sourcePort;
    }

    public Integer getDestinationPort() {
        return destinationPort;
    }

    public void setDestinationPort(Integer destinationPort) {
        this.destinationPort = destinationPort;
    }

    public String getProtocol() {
        return protocol;
    }

    public void setProtocol(String protocol) {
        this.protocol = protocol;
    }

    public Integer getPacketLength() {
        return packetLength;
    }

    public void setPacketLength(Integer packetLength) {
        this.packetLength = packetLength;
    }

    public String getPacketType() {
        return packetType;
    }

    public void setPacketType(String packetType) {
        this.packetType = packetType;
    }

    public String getTrafficType() {
        return trafficType;
    }

    public void setTrafficType(String trafficType) {
        this.trafficType = trafficType;
    }

    public String getPayloadData() {
        return payloadData;
    }

    public void setPayloadData(String payloadData) {
        this.payloadData = payloadData;
    }

    public String getMalwareIndicators() {
        return malwareIndicators;
    }

    public void setMalwareIndicators(String malwareIndicators) {
        this.malwareIndicators = malwareIndicators;
    }

    public BigDecimal getAnomalyScore() {
        return anomalyScore;
    }

    public void setAnomalyScore(BigDecimal anomalyScore) {
        this.anomalyScore = anomalyScore;
    }

    public String getAlertsWarnings() {
        return alertsWarnings;
    }

    public void setAlertsWarnings(String alertsWarnings) {
        this.alertsWarnings = alertsWarnings;
    }

    public String getAttackType() {
        return attackType;
    }

    public void setAttackType(String attackType) {
        this.attackType = attackType;
    }

    public String getAttackSignature() {
        return attackSignature;
    }

    public void setAttackSignature(String attackSignature) {
        this.attackSignature = attackSignature;
    }

    public String getActionTaken() {
        return actionTaken;
    }

    public void setActionTaken(String actionTaken) {
        this.actionTaken = actionTaken;
    }

    public String getSeverityLevel() {
        return severityLevel;
    }

    public void setSeverityLevel(String severityLevel) {
        this.severityLevel = severityLevel;
    }

    public String getUserInformation() {
        return userInformation;
    }

    public void setUserInformation(String userInformation) {
        this.userInformation = userInformation;
    }

    public String getDeviceInformation() {
        return deviceInformation;
    }

    public void setDeviceInformation(String deviceInformation) {
        this.deviceInformation = deviceInformation;
    }

    public String getNetworkSegment() {
        return networkSegment;
    }

    public void setNetworkSegment(String networkSegment) {
        this.networkSegment = networkSegment;
    }

    public String getGeoLocationData() {
        return geoLocationData;
    }

    public void setGeoLocationData(String geoLocationData) {
        this.geoLocationData = geoLocationData;
    }

    public String getProxyInformation() {
        return proxyInformation;
    }

    public void setProxyInformation(String proxyInformation) {
        this.proxyInformation = proxyInformation;
    }

    public String getFirewallLogs() {
        return firewallLogs;
    }

    public void setFirewallLogs(String firewallLogs) {
        this.firewallLogs = firewallLogs;
    }

    public String getIdsIpsAlerts() {
        return idsIpsAlerts;
    }

    public void setIdsIpsAlerts(String idsIpsAlerts) {
        this.idsIpsAlerts = idsIpsAlerts;
    }

    public String getLogSource() {
        return logSource;
    }

    public void setLogSource(String logSource) {
        this.logSource = logSource;
    }

    public String getHashRegistro() {
        return hashRegistro;
    }

    public void setHashRegistro(String hashRegistro) {
        this.hashRegistro = hashRegistro;
    }

}
