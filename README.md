# BlueTrace SOC Lab

BlueTrace e um laboratorio defensivo apresentado como um case de investigacao SOC. O projeto demonstra coleta de telemetria, engenharia de deteccao, triagem, resposta a incidentes e comunicacao tecnica.

## Case BT-2026-001

O primeiro cenario reproduz uma cadeia iniciada por PowerShell codificado, seguida por conexao externa e tentativa de persistencia. O objetivo nao e apenas gerar alertas, mas documentar como cada evidencia altera a decisao do analista.

## Estrutura

```text
.
├── index.html                  # Portfolio e narrativa principal
├── styles.css                 # Identidade visual responsiva
├── script.js                  # Interacoes progressivas
├── automation/enrich_ioc.py   # Normalizador local de IOCs
├── data/alerts.json           # Dataset sintetico do case
├── detections/                # Regras Sigma, eventos e test runner
├── docs/incident-report.md    # Relatorio tecnico do incidente
└── playbooks/                 # Procedimentos operacionais
```

## Executar localmente

```bash
python3 -m http.server 8000
```

Acesse `http://localhost:8000`.

## Validar deteccoes

```bash
python3 detections/test_detection.py
python3 automation/enrich_ioc.py 203.0.113.42 example.com
python3 tests/frontend_security_test.py
```

O console interativo permite filtrar alertas, abrir evidencias e classificar IOCs diretamente no navegador. Todo o dataset e sintetico e pode ser auditado em `data/alerts.json`.

O frontend não carrega fontes, analytics ou scripts de terceiros; não usa `innerHTML` para alertas; omite o IOC digitado da saída e limpa o campo após a classificação. Nunca cole indicadores, nomes, hosts, contas ou evidências reais. Consulte [PRIVACY.md](PRIVACY.md), [SECURITY.md](SECURITY.md) e [SECURITY_AUDIT.md](SECURITY_AUDIT.md).

## Principios do projeto

- Toda deteccao deve possuir hipotese e fonte de telemetria.
- Toda excecao deve possuir justificativa e prazo de revisao.
- Toda resposta deve preservar evidencias antes da remediacao.
- Metricas precisam ser reproduziveis e nao apenas decorativas.

> Os IPs, dominios e indicadores apresentados usam faixas reservadas para documentacao. O laboratorio deve ser executado apenas em ambiente controlado.
