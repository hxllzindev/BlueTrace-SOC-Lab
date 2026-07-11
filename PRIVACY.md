# Privacidade e LGPD

Telemetria de SOC pode conter usuário, IP, host, comando, arquivo, domínio, hash, localização indireta e outras informações pessoais ou confidenciais. Este repositório não aceita telemetria real.

O frontend contém apenas rótulos sintéticos e evidência sanitizada. Não recebe contato
pessoal, pesquisa livre, indicador digitado pelo usuário, linha de comando, IP ou
payload. O IOC Workbench executa somente um exemplo sintético constante, não envia
dados e não repete o indicador na resposta. Não há analytics, fontes remotas ou chamadas de rede.

Uma operação real precisaria de finalidade e base legal documentadas, minimização/pseudonimização na origem, controle de acesso, criptografia, retenção e descarte, auditoria de consultas, proteção de backups e canal para direitos do titular.

Referências oficiais:

- https://www2.camara.leg.br/legin/fed/lei/2018/lei-13709-14-agosto-2018-787077-normaatualizada-pl.html
- https://www.gov.br/anpd/pt-br/assuntos/titular-de-dados-1/direito-dos-titulares
- https://www.gov.br/anpd/pt-br/centrais-de-conteudo/materiais-educativos-e-publicacoes/processo-guia-orientativo-sobre-seguranca-da-informacao-para-agentes-de-tratamento-de-pequeno-porte.pdf
