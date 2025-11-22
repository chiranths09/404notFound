// Simplified and robust popup controller
document.querySelectorAll('.tab-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    const tab = btn.dataset.tab;
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    document.getElementById(`tab-${tab}`).classList.add('active');
    if (tab === 'current') loadCurrentPageAnalysis();
    if (tab === 'monitor') loadMonitoringStats();
  });
});

const fileInput = document.getElementById('fileInput');
const analyzeBtn = document.getElementById('analyzeBtn');
const viewConnectionsBtn = document.getElementById('viewConnectionsBtn');
const rescanBtn = document.getElementById('rescanBtn');
const statusEl = document.getElementById('status');
const outputEl = document.getElementById('output');

function setStatus(s, loading=false){ statusEl.innerHTML = loading ? s + ' <span style="display:inline-block;width:16px;height:16px;border:2px solid rgba(0,0,0,0.1);border-top-color:#667eea;border-radius:50%;animation:spin 1s linear infinite;">' : s; }
function setOutput(html){ outputEl.innerHTML = html; }

async function loadCurrentPageAnalysis(){
  setStatus('Loading page analysis...', true);
  chrome.runtime.sendMessage({ type: 'getPageAnalysis' }, (response) => {
    const analysis = response?.analysis;
    const infoDiv = document.getElementById('currentPageInfo');
    const badge = document.getElementById('currentRiskBadge');
    if (!analysis) {
      infoDiv.innerHTML = '<p style="font-size:12px;color:#666;">No analysis available. Visit a webpage to scan.</p>';
      setStatus('');
      return;
    }
    badge.textContent = `${analysis.riskLevel} (${analysis.riskScore})`;
    badge.className = 'risk-badge risk-' + analysis.riskLevel.toLowerCase();
    let warnings = [];
    if (analysis.homoglyphs && analysis.homoglyphs.length) warnings.push(`Homoglyphs: ${analysis.homoglyphs.length}`);
    if (analysis.suspiciousTLDs && analysis.suspiciousTLDs.length) warnings.push(`Suspicious TLDs: ${analysis.suspiciousTLDs.join(', ')}`);
    if (analysis.isIP) warnings.push('Direct IP address connection');
    if (analysis.trackers && analysis.trackers.length) warnings.push(`Trackers: ${analysis.trackers.length}`);
    if (analysis.randomSubstring && analysis.randomSubstring.detected) warnings.push('Random-looking subdomain detected');
    let html = `<div style="font-size:12px;color:#666;">Current URL</div><div style="font-size:11px;color:#333;word-break:break-all;margin-top:4px;">${analysis.hostname}</div>`;
    if (warnings.length) {
      html += '<ul style="margin:8px 0;padding:0;list-style:none;">';
      warnings.forEach(w => { html += `<li style="padding:6px 8px;background:#fef3c7;border-left:3px solid #f59e0b;margin-bottom:6px;border-radius:4px;font-size:12px;color:#92400e;">⚠️ ${w}</li>`; });
      html += '</ul>';
    } else {
      html += '<div style="padding:6px 8px;background:#dbeafe;border-left:3px solid #3b82f6;margin-bottom:6px;border-radius:4px;font-size:12px;color:#1e40af;">✓ No security issues detected</div>';
    }
    if (analysis.externalConnections && analysis.externalConnections.length) {
      html += `<div style="margin-top:8px;font-size:11px;font-weight:bold;">External Connections (${analysis.externalConnections.length})</div><div style="max-height:80px;overflow-y:auto;font-size:10px;color:#666;">${analysis.externalConnections.slice(0,10).join('<br>')}${analysis.externalConnections.length>10?'<br>...':''}</div>`;
    }
    infoDiv.innerHTML = html;
    setStatus('✓ Analysis complete');
  });
}

rescanBtn.addEventListener('click', async () => {
  setStatus('Rescanning...', true);
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  chrome.tabs.sendMessage(tab.id, { type: 'rescanPage' }, () => { setTimeout(loadCurrentPageAnalysis, 800); });
});

async function loadMonitoringStats(){
  setStatus('Loading monitoring stats...', true);
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab) { setStatus('No active tab'); return; }
  const key = `network_tab_${tab.id}`;
  chrome.storage.local.get([key], (res) => {
    const map = res[key] || {};
    const hosts = Object.entries(map).sort((a,b)=>b[1].count-a[1].count);
    document.getElementById('connectionCount').textContent = hosts.length;
    const totalReqs = hosts.reduce((s,[,v])=>s+(v.count||0),0);
    document.getElementById('downloadCount').textContent = totalReqs;
    let html = '<div style="font-size:11px;max-height:220px;overflow:auto;">';
    if (hosts.length===0) html += '<div style="padding:6px;background:#f9fafb;border-radius:4px;color:#333;">No external connections recorded.</div>';
    hosts.slice(0,40).forEach(([host,data])=>{
      html += `<div style="padding:6px;border-bottom:1px solid #eee;"><strong>${host}</strong><br><span style="color:#666;">Requests: ${data.count} | Last: ${new Date(data.last_seen).toLocaleTimeString()}</span></div>`;
    });
    html += '</div>';
    setOutput(html);
    setStatus(`Showing ${hosts.length} hosts`);
  });
}

viewConnectionsBtn.addEventListener('click', loadMonitoringStats);

// Simple local analyze
analyzeBtn.addEventListener('click', async () => {
  const f = fileInput.files[0];
  if (!f) return setStatus('Choose a file');
  setStatus('Reading file...', true);
  const buf = await f.arrayBuffer();
  try {
    const txt = new TextDecoder().decode(new Uint8Array(buf));
    const j = JSON.parse(txt);
    setOutput('<pre>'+JSON.stringify(j,null,2)+'</pre>');
    setStatus('Done');
  } catch(e) {
    setOutput('<pre>'+ (new TextDecoder().decode(new Uint8Array(buf)).slice(0,2000)) +'</pre>');
    setStatus('Displayed file (not JSON)');
  }
});

// Initialize
loadCurrentPageAnalysis();
