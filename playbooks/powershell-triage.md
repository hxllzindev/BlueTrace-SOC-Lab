# Playbook: PowerShell suspeito

## Objetivo

Validar alertas de PowerShell, determinar escopo e executar contencao proporcional sem destruir evidencias.

## Triagem inicial

1. Confirmar host, usuario, horario e regra que originou o alerta.
2. Preservar comando completo, processo pai, hash, conexoes e arvore de processos.
3. Decodificar o conteudo em ambiente isolado. Nunca executar o payload.
4. Verificar se a atividade corresponde a automacao administrativa aprovada.

## Escopo

1. Pesquisar o mesmo hash, dominio, IP e command line em todos os ativos.
2. Revisar autenticacoes do usuario nas 24 horas anteriores.
3. Buscar persistencia por tarefas agendadas, servicos e chaves Run.

## Criterios de escalonamento

- Processo pai incomum, como Office ou navegador.
- Download ou conexao externa apos a execucao.
- Tentativa de persistencia ou acesso a credenciais.
- Mesmo indicador observado em mais de um ativo.

## Contencao

1. Isolar o host quando houver execucao maliciosa confirmada.
2. Bloquear indicadores somente apos validar o risco de impacto operacional.
3. Preservar memoria e artefatos volateis quando exigido pelo caso.
4. Revogar sessoes e redefinir credenciais se houver evidencia de comprometimento.

## Encerramento

Registrar evidencias, decisoes, responsaveis, tempos de deteccao e contencao, alem de oportunidades de melhoria da regra.
