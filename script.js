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
  { id: 'ALT-1042', time: '09:14:08', severity: 'high', title: 'PowerShell codificado', host: 'WS-FIN-01', user: 'LAB\\analyst', technique: 'T1059.001', rule: 'Suspicious Encoded PowerShell', status: 'CONFIRMADO', evidence: 'WINWORD.EXE → powershell.exe -nop -w hidden -enc JAB...', next: 'Correlacionar conexões de rede e preservar a árvore de processos.' },
  { id: 'ALT-1043', time: '09:16:21', severity: 'high', title: 'Conexão para infraestrutura rara', host: 'WS-FIN-01', user: 'LAB\\analyst', technique: 'T1105', rule: 'Rare External Destination After Script', status: 'CONFIRMADO', evidence: 'powershell.exe → 203.0.113.42:443', next: 'Enriquecer o destino e buscar o indicador em todos os ativos.' },
  { id: 'ALT-1044', time: '09:18:44', severity: 'medium', title: 'Nova tarefa agendada', host: 'WS-FIN-01', user: 'NT AUTHORITY\\SYSTEM', technique: 'T1053.005', rule: 'Suspicious Scheduled Task Creation', status: 'CONFIRMADO', evidence: 'schtasks /create /tn UpdateCheck /tr C:\\ProgramData\\update.ps1', next: 'Exportar a tarefa, coletar o payload e iniciar contenção.' },
  { id: 'ALT-1037', time: '08:51:02', severity: 'medium', title: 'PowerShell administrativo', host: 'SRV-ADM-01', user: 'LAB\\svc_backup', technique: 'T1059.001', rule: 'Suspicious Encoded PowerShell', status: 'BENIGNO', evidence: 'backup-agent.exe → powershell.exe -File rotate.ps1', next: 'Documentar contexto legítimo; nenhuma exceção ampla necessária.' }
];

const alertList = document.querySelector('#alert-list');
const alertDetail = document.querySelector('#alert-detail');
const alertSearch = document.querySelector('#alert-search');
let severityFilter = 'all';

function renderAlerts() {
  const query = alertSearch.value.trim().toLowerCase();
  const filtered = alerts.filter((alert) => {
    const matchesSeverity = severityFilter === 'all' || alert.severity === severityFilter;
    const haystack = `${alert.title} ${alert.host} ${alert.technique} ${alert.rule}`.toLowerCase();
    return matchesSeverity && haystack.includes(query);
  });
  alertList.innerHTML = filtered.length ? filtered.map((alert) => `
    <button class="alert-row" data-alert-id="${alert.id}">
      <span class="severity ${alert.severity}">${alert.severity}</span>
      <span><b>${alert.title}</b><small>${alert.id} · ${alert.host}</small></span>
      <time>${alert.time}</time>
    </button>`).join('') : '<p class="empty-state">Nenhum alerta corresponde aos filtros.</p>';
  document.querySelectorAll('.alert-row').forEach((row) => row.classList.toggle('selected', alertDetail.dataset.alertId === row.dataset.alertId));
}

function openAlert(id) {
  const alert = alerts.find((item) => item.id === id);
  if (!alert) return;
  alertDetail.dataset.alertId = id;
  document.querySelectorAll('.alert-row').forEach((row) => row.classList.toggle('selected', row.dataset.alertId === id));
  alertDetail.innerHTML = `
    <div class="detail-head"><span class="severity ${alert.severity}">${alert.severity}</span><b>${alert.status}</b></div>
    <p class="detail-id">${alert.id} · ${alert.time}</p><h3>${alert.title}</h3>
    <dl><div><dt>HOST</dt><dd>${alert.host}</dd></div><div><dt>USUÁRIO</dt><dd>${alert.user}</dd></div><div><dt>MITRE</dt><dd>${alert.technique}</dd></div><div><dt>REGRA</dt><dd>${alert.rule}</dd></div></dl>
    <div class="detail-block"><span>EVIDÊNCIA</span><code>${alert.evidence}</code></div>
    <div class="detail-block next"><span>PRÓXIMA AÇÃO</span><p>${alert.next}</p></div>`;
}

alertList.addEventListener('click', (event) => {
  const row = event.target.closest('[data-alert-id]');
  if (row) openAlert(row.dataset.alertId);
});
alertSearch.addEventListener('input', renderAlerts);
document.querySelectorAll('.filter-button').forEach((button) => button.addEventListener('click', () => {
  severityFilter = button.dataset.severity;
  document.querySelectorAll('.filter-button').forEach((item) => item.classList.toggle('active', item === button));
  document.querySelectorAll('.filter-button').forEach((item) => item.setAttribute('aria-pressed', String(item === button)));
  renderAlerts();
}));

function classifyIndicator(rawValue) {
  const value = rawValue.trim();
  const ipv4 = value.match(/^(\d{1,3})(\.\d{1,3}){3}$/);
  if (ipv4 && value.split('.').every((part) => Number(part) <= 255)) return { value, type: 'ip', valid: true, note: 'Pronto para enriquecimento em fonte autorizada' };
  if (/^[a-fA-F0-9]{32}$/.test(value)) return { value: value.toLowerCase(), type: 'hash', algorithm: 'md5', valid: true };
  if (/^[a-fA-F0-9]{40}$/.test(value)) return { value: value.toLowerCase(), type: 'hash', algorithm: 'sha1', valid: true };
  if (/^[a-fA-F0-9]{64}$/.test(value)) return { value: value.toLowerCase(), type: 'hash', algorithm: 'sha256', valid: true };
  if (/^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/.test(value)) return { value: value.toLowerCase(), type: 'domain', valid: true };
  return { value, type: 'unknown', valid: false };
}

document.querySelector('#ioc-form').addEventListener('submit', (event) => {
  event.preventDefault();
  document.querySelector('#ioc-output').textContent = JSON.stringify(classifyIndicator(document.querySelector('#ioc-input').value), null, 2);
});

renderAlerts();
openAlert('ALT-1042');
