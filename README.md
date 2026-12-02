
# cvsdatabase — Projeto 1 (CSV para Banco de Dados)

Aplicação Java com Spring Boot para leitura, validação, deduplicação e persistência de registros de ataques cibernéticos a partir do arquivo `cybersecurity_attacks.csv` no PostgreSQL.

## Autores

- FELIPPE SOARES SANTOS SILVA
- LINCOLN VINICIUS SOUSA E SOUZA
- MAKAWLLIM TOMÉ DE JESUS
- RAFAEL FERREIRA PENNA DOS SANTOS

## Pré-requisitos

- **Java:** 25
- **Build:** Maven Wrapper (`./mvnw`)
- **Banco de dados:** PostgreSQL 16 (`localhost:5432`, banco `cybersecurity`)
- **Dataset:** `dados/cybersecurity_attacks.csv` (25 colunas)

## Configuração de ambiente

A aplicação lê as credenciais do banco via variáveis de ambiente (`src/main/resources/application.yaml`):

```bash
export DB_URL="jdbc:postgresql://localhost:5432/cybersecurity"
export DB_USER="seu_usuario"
export DB_PASSWORD="sua_senha"
```

## Como executar os testes

```bash
./mvnw clean test
```

A suíte executa testes unitários, de validação, de controller (`@WebMvcTest`) e o teste de fluxo integrado (`ImportacaoFluxoCompletoTest`), cobrindo leitura, validação, relatório de erros, idempotência e validação de 25 colunas.

## Como executar a aplicação e importar o CSV

```bash
./mvnw spring-boot:run
```

Na inicialização (`ImportacaoInicialRunner`), o fluxo lê `dados/cybersecurity_attacks.csv`, converte e valida os registros, calcula o hash `SHA-256` (`hash_registro`), ignora duplicados já existentes no banco ou repetidos no lote e persiste apenas os registros inéditos.

## Conferência no PostgreSQL

Conecte-se ao banco `cybersecurity` e valide os registros carregados:

```sql
-- Total de registros persistidos
SELECT COUNT(*) FROM ataques_ciberneticos;

-- Conferir ausência de duplicidade por hash_registro
SELECT hash_registro, COUNT(*)
FROM ataques_ciberneticos
GROUP BY hash_registro
HAVING COUNT(*) > 1;

-- Amostra de registros
SELECT id, data_hora, ip_origem, ip_destino, tipo_ataque, nivel_gravidade, pontuacao_anomalia
FROM ataques_ciberneticos
LIMIT 10;
```

## Endpoints de consulta disponíveis

A API REST também expõe endpoints de consulta sobre os dados armazenados:

- `GET /api/ataques/` — status da aplicação e lista de endpoints
- `GET /api/ataques` — listagem paginada com filtros opcionais `tipoAtaque` e `nivelGravidade`
- `GET /api/ataques/{id}` — busca por ID (retorna `404` se não encontrado)
