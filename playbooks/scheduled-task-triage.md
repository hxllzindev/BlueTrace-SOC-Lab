# Playbook: tarefa agendada suspeita

## Validacao

1. Colete nome, autor, gatilho, acao e XML completo da tarefa.
2. Confirme o processo criador e a conta utilizada.
3. Calcule o hash do executavel ou script configurado.
4. Compare a criacao com janelas de mudanca autorizadas.

## Escopo

Pesquise o nome da tarefa, caminho da acao e hash em todos os endpoints. Revise eventos 4698 e 4702, alem de criacao de processos pelo Task Scheduler.

## Contencao

Desabilite a tarefa antes de remove-la, preserve o XML e isole o host quando houver payload malicioso confirmado.
