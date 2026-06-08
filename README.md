# DNS Analyzer — Trabalho 1

Ferramenta de análise DNS implementada do zero em Java (RFC 1035),
sem uso de bibliotecas de abstração DNS.

## Requisitos

- Java 11 ou superior
- Sem dependências externas — apenas biblioteca padrão Java (`javax.net.ssl` para DoT)

## Estrutura

```
t1/
├── Main.java          # Ponto de entrada / CLI
├── Config.java        # Lista de servidores e domínios de teste
├── DnsMessage.java    # Montagem e parsing de mensagens DNS (RFC 1035)
├── DnsClient.java     # Consultas UDP (DatagramSocket) e DoT (SSLSocket)
├── DnsScanner.java    # Scanner multi-servidor, detecção de bloqueio, benchmark
├── DnsResponse.java   # Dados de uma resposta DNS
├── DnsRecord.java     # Dados de um Resource Record
├── ServerInfo.java    # Dados de um servidor DNS
└── ServerStats.java   # Estatísticas de desempenho
```

## Como compilar

```bash
javac *.java
```

## Como executar

### Análise completa (scan + benchmark + DoT)
```bash
java Main
```

### Consultar um único domínio em todos os servidores
```bash
java Main scan www.pucrs.br
java Main scan polymarket.com
```

### Benchmark de desempenho (UDP, 10 consultas por servidor)
```bash
java Main bench
```

### Consulta via DNS over TLS (Parte 3)
```bash
java Main dot internetbadguys.com
```

### Benchmark DoT vs UDP (Parte 3)
```bash
java Main dot-bench
```

## Saída

- Tabelas formatadas no terminal com RCODE, IPs retornados e latência por servidor.
- Relatório automático de bloqueios por domínio.
- Arquivos CSV gerados na pasta de execução:
  - `dns_results_scan_<timestamp>.csv` — resultado de cada consulta individual
  - `dns_results_benchmark_<timestamp>.csv` — estatísticas de desempenho UDP
  - `dns_results_dot_vs_udp_<timestamp>.csv` — comparação DoT × UDP

## Detecção de bloqueio

A ferramenta identifica automaticamente:

| Status | Técnica | Descrição |
|--------|---------|-----------|
| BLOQUEADO | NXDOMAIN | Domínio retornado como inexistente |
| BLOQUEADO | REFUSED | Servidor recusa a consulta |
| BLOQUEADO | IP_NULO | Resposta com `0.0.0.0` ou `127.0.0.1` |
| BLOQUEADO | TIMEOUT | Servidor não respondeu no prazo |
| SUSPEITO | IP_DIVERGENTE | IP diferente do consenso dos outros servidores |
| FALHA | SERVFAIL | Servidor retornou falha interna |

## Servidores testados (20 total)

| Servidor | IP | Categoria |
|---|---|---|
| Google | 8.8.8.8 | sem_filtro |
| Google (secundário) | 8.8.4.4 | sem_filtro |
| Cloudflare | 1.1.1.1 | sem_filtro |
| Cloudflare (secund.) | 1.0.0.1 | sem_filtro |
| Quad9 (sem filtro) | 9.9.9.10 | sem_filtro |
| Verisign | 64.6.64.6 | sem_filtro |
| Quad9 | 9.9.9.9 | seguranca |
| OpenDNS | 208.67.222.222 | seguranca |
| CleanBrowsing Sec. | 185.228.168.9 | seguranca |
| AdGuard DNS | 94.140.14.14 | seguranca |
| Cloudflare Family | 1.1.1.3 | familiar |
| OpenDNS Family | 208.67.222.123 | familiar |
| CleanBrowsing Family | 185.228.168.168 | familiar |
| AdGuard Family | 94.140.14.15 | familiar |
| Control D | 76.76.2.0 | adicional |
| Comodo Secure | 8.26.56.26 | adicional |
| Yandex DNS | 77.88.8.8 | adicional |
| Yandex Safe | 77.88.8.1 | adicional |
| SafeDNS | 195.46.39.39 | adicional |
| Alternate DNS | 198.101.242.72 | adicional |

## Servidores DoT (Parte 3)

| Servidor | Hostname | IP |
|---|---|---|
| Google DoT | dns.google | 8.8.8.8 |
| Cloudflare DoT | one.one.one.one | 1.1.1.1 |
| Quad9 DoT | dns.quad9.net | 9.9.9.9 |

## Referências

- RFC 1035 — Domain Names: Implementation and Specification
- RFC 7858 — DNS over Transport Layer Security (DoT)
