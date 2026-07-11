const observer = new IntersectionObserver((entries) => {
  entries.forEach((entry) => {
    if (entry.isIntersecting) {
      entry.target.classList.add('visible');
      observer.unobserve(entry.target);
    }
  });
}, { threshold: 0.12 });

document.querySelectorAll('.reveal').forEach((element) => observer.observe(element));

const menuButton = document.querySelector('.menu-button');
const navigation = document.querySelector('nav');

menuButton.addEventListener('click', () => {
  const isOpen = navigation.classList.toggle('open');
  menuButton.setAttribute('aria-expanded', String(isOpen));
});

navigation.querySelectorAll('a').forEach((link) => link.addEventListener('click', () => {
  navigation.classList.remove('open');
  menuButton.setAttribute('aria-expanded', 'false');
}));

const alerts = [
  { id: 'ALT-1042', time: '09:14:08', severity: 'high', title: 'PowerShell codificado', asset: 'ATIVO-SINTÉTICO-01', identity: 'IDENTIDADE-SINTÉTICA-01', technique: 'T1059.001', rule: 'Suspicious Encoded PowerShell', status: 'CONFIRMADO', evidence: 'Processo de documento → PowerShell com payload removido', next: 'Correlacionar conexões de rede e preservar a árvore de processos.' },
  { id: 'ALT-1043', time: '09:16:21', severity: 'high', title: 'Conexão para infraestrutura rara', asset: 'ATIVO-SINTÉTICO-01', identity: 'IDENTIDADE-SINTÉTICA-01', technique: 'T1105', rule: 'Rare External Destination After Script', status: 'CONFIRMADO', evidence: 'PowerShell → IP reservado para documentação:443', next: 'Enriquecer o destino e buscar o indicador em todos os ativos.' },
  { id: 'ALT-1044', time: '09:18:44', severity: 'medium', title: 'Nova tarefa agendada', asset: 'ATIVO-SINTÉTICO-01', identity: 'CONTA-SINTÉTICA-DE-SISTEMA', technique: 'T1053.005', rule: 'Suspicious Scheduled Task Creation', status: 'CONFIRMADO', evidence: 'Criação de tarefa com caminho e payload removidos', next: 'Exportar a tarefa, coletar o payload e iniciar contenção.' },
  { id: 'ALT-1037', time: '08:51:02', severity: 'medium', title: 'PowerShell administrativo', asset: 'ATIVO-SINTÉTICO-02', identity: 'IDENTIDADE-SINTÉTICA-02', technique: 'T1059.001', rule: 'Suspicious Encoded PowerShell', status: 'BENIGNO', evidence: 'Agente de backup → script administrativo sintético', next: 'Documentar contexto legítimo; nenhuma exceção ampla necessária.' }
];

const alertList = document.querySelector('#alert-list');
const alertDetail = document.querySelector('#alert-detail');
let severityFilter = 'all';

function renderAlerts() {
  const filtered = alerts.filter((alert) => {
    const matchesSeverity = severityFilter === 'all' || alert.severity === severityFilter;
    return matchesSeverity;
  });
  alertList.replaceChildren();
  if (!filtered.length) {
    const empty = document.createElement('p');
    empty.className = 'empty-state';
    empty.textContent = 'Nenhum alerta corresponde aos filtros.';
    alertList.append(empty);
  }
  filtered.forEach((alert) => {
    const row = document.createElement('button');
    row.className = 'alert-row';
    row.dataset.alertId = alert.id;
    const severity = document.createElement('span');
    severity.className = `severity ${alert.severity}`;
    severity.textContent = alert.severity;
    const summary = document.createElement('span');
    const title = document.createElement('b');
    title.textContent = alert.title;
    const metadata = document.createElement('small');
    metadata.textContent = `${alert.id} · ${alert.asset}`;
    summary.append(title, metadata);
    const time = document.createElement('time');
    time.textContent = alert.time;
    row.append(severity, summary, time);
    alertList.append(row);
  });
  document.querySelectorAll('.alert-row').forEach((row) => row.classList.toggle('selected', alertDetail.dataset.alertId === row.dataset.alertId));
}

function openAlert(id) {
  const alert = alerts.find((item) => item.id === id);
  if (!alert) return;
  alertDetail.dataset.alertId = id;
  document.querySelectorAll('.alert-row').forEach((row) => row.classList.toggle('selected', row.dataset.alertId === id));
  alertDetail.replaceChildren();
  const head = document.createElement('div');
  head.className = 'detail-head';
  const severity = document.createElement('span');
  severity.className = `severity ${alert.severity}`;
  severity.textContent = alert.severity;
  const status = document.createElement('b');
  status.textContent = alert.status;
  head.append(severity, status);
  const identifier = document.createElement('p');
  identifier.className = 'detail-id';
  identifier.textContent = `${alert.id} · ${alert.time}`;
  const title = document.createElement('h3');
  title.textContent = alert.title;
  const attributes = document.createElement('dl');
  [['ATIVO', alert.asset], ['IDENTIDADE', alert.identity], ['MITRE', alert.technique], ['REGRA', alert.rule]].forEach(([label, value]) => {
    const item = document.createElement('div');
    const term = document.createElement('dt');
    const description = document.createElement('dd');
    term.textContent = label;
    description.textContent = value;
    item.append(term, description);
    attributes.append(item);
  });
  const evidence = document.createElement('div');
  evidence.className = 'detail-block';
  const evidenceLabel = document.createElement('span');
  evidenceLabel.textContent = 'EVIDÊNCIA SANITIZADA';
  const evidenceValue = document.createElement('code');
  evidenceValue.textContent = alert.evidence;
  evidence.append(evidenceLabel, evidenceValue);
  const next = document.createElement('div');
  next.className = 'detail-block next';
  const nextLabel = document.createElement('span');
  nextLabel.textContent = 'PRÓXIMA AÇÃO';
  const nextValue = document.createElement('p');
  nextValue.textContent = alert.next;
  next.append(nextLabel, nextValue);
  alertDetail.append(head, identifier, title, attributes, evidence, next);
}

alertList.addEventListener('click', (event) => {
  const row = event.target.closest('[data-alert-id]');
  if (row) openAlert(row.dataset.alertId);
});
document.querySelectorAll('.filter-button').forEach((button) => button.addEventListener('click', () => {
  severityFilter = button.dataset.severity;
  document.querySelectorAll('.filter-button').forEach((item) => item.classList.toggle('active', item === button));
  document.querySelectorAll('.filter-button').forEach((item) => item.setAttribute('aria-pressed', String(item === button)));
  renderAlerts();
}));

function classifyIndicator(rawValue) {
  const value = rawValue.trim();
  const ipv4 = value.match(/^(\d{1,3})(\.\d{1,3}){3}$/);
  if (ipv4 && value.split('.').every((part) => Number(part) <= 255)) return { type: 'ip', valid: true, note: 'Valor omitido; pronto para enriquecimento autorizado' };
  if (/^[a-fA-F0-9]{32}$/.test(value)) return { type: 'hash', algorithm: 'md5', valid: true, value_omitted: true };
  if (/^[a-fA-F0-9]{40}$/.test(value)) return { type: 'hash', algorithm: 'sha1', valid: true, value_omitted: true };
  if (/^[a-fA-F0-9]{64}$/.test(value)) return { type: 'hash', algorithm: 'sha256', valid: true, value_omitted: true };
  if (/^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/.test(value)) return { type: 'domain', valid: true, value_omitted: true };
  return { type: 'unknown', valid: false, value_omitted: true };
}

document.querySelector('#ioc-demo').addEventListener('click', () => {
  document.querySelector('#ioc-output').textContent = JSON.stringify(classifyIndicator('203.0.113.42'), null, 2);
});

renderAlerts();
openAlert('ALT-1042');
