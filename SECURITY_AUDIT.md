# Auditoria de segurança — 11 de julho de 2026

## Base

O checkout `7d49bc5` já havia passado por uma varredura profunda com seis workers, 54 recibos de cobertura e zero candidatos plausíveis. A revisão atual confirmou que o escopo continua estático e acrescentou controles exigidos para privacidade no frontend.

## Melhorias

- Removidas fontes e conexões de terceiros.
- Adicionadas CSP e política de referrer no documento.
- Substituída toda renderização dinâmica de alertas via `innerHTML` por DOM seguro e `textContent`.
- Substituídos hosts, usuários e comandos realistas por ativos, identidades e evidências explicitamente sintéticos/sanitizados.
- IOC Workbench deixa de devolver o valor recebido e limpa a entrada após classificação.
- Dataset público usa apenas identificadores sintéticos.
- Adicionadas políticas de segurança, LGPD e teste regressivo do frontend.
- Removidos `mailto`, pesquisa livre, entrada arbitrária de IOC e evidências com
  aparência de comando/IP; o workbench agora usa apenas um exemplo sintético constante.

## Verificação

- `python3 detections/test_detection.py`: 5/5 testes aprovados.
- `python3 tests/frontend_security_test.py`: valida ausência de sinks HTML, recursos externos e eco de IOC.
- `automation/enrich_ioc.py` continua local, determinístico e sem rede.

## Limite

O projeto é um portfólio, não um SIEM real. Publicação de telemetria verdadeira exigiria backend autenticado, minimização, autorização, criptografia, retenção e governança LGPD.
