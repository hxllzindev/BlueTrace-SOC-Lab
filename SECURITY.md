# Política de segurança

BlueTrace é um portfólio estático e local. Não possui backend, autenticação, sessão, upload, banco ou integração externa. Todo conteúdo deve ser sintético.

## Controles

- CSP via meta tag, política `no-referrer` e nenhuma fonte, analytics ou script de terceiros.
- Renderização dos alertas com criação de elementos e `textContent`, sem sinks HTML.
- IOC classificado localmente; o valor não aparece na saída, não é armazenado e o campo é limpo após o uso.
- Ativos, identidades, evidências e IPs visíveis são rótulos sintéticos ou faixas reservadas para documentação.
- Helpers Python não executam shell, não fazem rede e não escrevem arquivos.

## Reporte

Relate falhas privadamente com evidência sanitizada. Não publique dados pessoais, indicadores reais, credenciais ou detalhes exploráveis em issues.

Em incidente com dados pessoais, contenha o acesso, preserve evidência sanitizada, identifique dados/titulares afetados e avalie risco ou dano relevante. Quando aplicável, siga a LGPD e a Resolução CD/ANPD nº 15/2024 para comunicação à ANPD e aos titulares e retenção do registro.
