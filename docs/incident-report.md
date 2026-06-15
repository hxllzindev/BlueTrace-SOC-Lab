# Relatorio de Incidente BT-2026-001

**Classificacao:** Alta  
**Status:** Contido  
**Ambiente:** Laboratorio controlado  
**Data:** 15 de junho de 2026

## Resumo executivo

Uma execucao suspeita de PowerShell foi identificada no ativo `WS-FIN-01`. A investigacao correlacionou criacao de processo, conexao de rede e tentativa de persistencia. O host foi isolado e os indicadores foram pesquisados nos demais ativos, sem evidencia de propagacao.

## Hipotese inicial

Um documento iniciou PowerShell com comando codificado para reduzir a visibilidade do conteudo e obter um segundo estagio a partir de infraestrutura externa.

## Timeline

| Horario | Evento | Evidencia |
|---|---|---|
| 09:14:08 | PowerShell codificado | Sysmon Event ID 1 |
| 09:16:21 | Conexao externa | Sysmon Event ID 3 |
| 09:18:44 | Tarefa agendada criada | Windows Event ID 4698 |
| 09:22:55 | Host isolado | Registro do playbook |

## Escopo e impacto

- Um de quatro hosts apresentou a cadeia investigada.
- Nenhuma evidencia de movimento lateral foi encontrada.
- Os dados usados sao sinteticos e nao representam uma organizacao real.

## Mapeamento ATT&CK

- T1059.001 - PowerShell
- T1027 - Obfuscated Files or Information
- T1105 - Ingress Tool Transfer
- T1053.005 - Scheduled Task

## Resposta

O ativo foi isolado, os indicadores foram bloqueados e as sessoes do usuario foram invalidadas. A equipe preservou os eventos relevantes antes da remediacao.

## Melhorias propostas

1. Adicionar contexto do processo pai ao alerta.
2. Testar a regra contra automacoes administrativas legitimas.
3. Criar correlacao entre PowerShell codificado e conexao externa em cinco minutos.
4. Revisar cobertura de acesso a credenciais, atualmente declarada como lacuna.
