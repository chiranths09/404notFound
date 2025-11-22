// Background service worker - per-tab network mapping, improved download flow,
// auto-badge updates, navigation-triggered page rescans, and download approval via notification.

let pageAnalyses = {};
let downloadMonitoring = true;
let networkMonitoring = true;

// Permission weights (same as before)
const PERMISSION_WEIGHTS = {
  cookies: 35,
  history: 35,
  webRequest: 45,
  webRequestBlocking: 60,
  tabs: 20,
  activeTab: 5,
  downloads: 30,
  bookmarks: 10,
  storage: 10,
  management: 20
};

const MALICIOUS_EXTENSIONS = [
  '.exe', '.bat', '.cmd', '.scr', '.pif', '.vbs', '.js', '.jar',
  '.msi', '.app', '.deb', '.rpm', '.dmg', '.pkg', '.sh', '.ps1', '.run', '.bin'
];

const pendingDownloads = {};

function networkKeyForTab(tabId) {
  return `network_tab_${tabId}`;
}

function analyzeDownload(download) {
  const analysis = {
    id: download.id,
    filename: download.filename || (download.url ? (new URL(download.url)).pathname.split('/').pop() : 'unknown'),
    url: download.url,
    fileSize: download.fileSize || 0,
    riskScore: 0,
    risks: []
  };

  const name = analysis.filename || '';
  const idx = name.lastIndexOf('.');
  const ext = idx >= 0 ? name.substring(idx).toLowerCase() : '';
  if (MALICIOUS_EXTENSIONS.includes(ext)) {
    analysis.riskScore += 40;
    analysis.risks.push('Executable file type detected: ' + ext);
  }

  try {
    const url = new URL(download.url);
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(url.hostname)) {
      analysis.riskScore += 25;
      analysis.risks.push('Download from IP address');
    }
    const suspiciousTLDs = ['.ru', '.tk', '.xyz', '.cf', '.ga', '.ml', '.gq'];
    if (suspiciousTLDs.some(tld => url.hostname.endsWith(tld))) {
      analysis.riskScore += 30;
      analysis.risks.push('Suspicious domain extension');
    }
    if (url.protocol !== 'https:') {
      analysis.riskScore += 15;
      analysis.risks.push('Insecure HTTP connection');
    }
  } catch (e) {
    analysis.riskScore += 10;
    analysis.risks.push('Invalid download URL');
  }

  analysis.riskLevel = analysis.riskScore <= 25 ? 'Low' :
                       analysis.riskScore <= 50 ? 'Moderate' : 'High';

  return analysis;
}

function showDownloadApprovalNotification(downloadId, analysis) {
  const notifId = `download_${downloadId}`;
  chrome.notifications.create(notifId, {
    type: 'basic',
    iconUrl: 'icons/icon48.png',
    title: '🛡️ Dangerous Download Detected',
    message: `${analysis.filename}\nRisks: ${analysis.risks.join(', ')}\nScore: ${analysis.riskScore}`,
    buttons: [{ title: 'Continue' }, { title: 'Cancel' }],
    priority: 2,
    requireInteraction: true
  }, () => {});
}

chrome.notifications.onButtonClicked.addListener((notifId, btnIdx) => {
  if (!notifId || !notifId.startsWith('download_')) return;
  const downloadId = parseInt(notifId.split('_')[1], 10);
  const pending = pendingDownloads[downloadId];
  if (!pending) { chrome.notifications.clear(notifId); return; }
  if (btnIdx === 0) {
    chrome.downloads.resume(downloadId, () => { chrome.notifications.clear(notifId); delete pendingDownloads[downloadId]; });
  } else {
    chrome.downloads.cancel(downloadId, () => { chrome.notifications.clear(notifId); delete pendingDownloads[downloadId]; });
  }
});

chrome.notifications.onClosed.addListener((notifId, byUser) => {
  if (!notifId || !notifId.startsWith('download_')) return;
  const downloadId = parseInt(notifId.split('_')[1], 10);
  if (pendingDownloads[downloadId]) delete pendingDownloads[downloadId];
});

chrome.downloads.onCreated.addListener(async (downloadItem) => {
  if (!downloadMonitoring) return;
  const analysis = analyzeDownload(downloadItem);
  chrome.storage.local.set({ [`download_${downloadItem.id}`]: analysis });
  if (analysis.riskScore > 50) {
    try { await chrome.downloads.pause(downloadItem.id); } catch(e) {}
    pendingDownloads[downloadItem.id] = { download: downloadItem, analysis };
    showDownloadApprovalNotification(downloadItem.id, analysis);
  }
});

chrome.webRequest.onBeforeRequest.addListener((details) => {
  if (!networkMonitoring) return;
  const tabId = details.tabId;
  if (typeof tabId !== 'number' || tabId < 0) return;
  try {
    const url = new URL(details.url);
    const host = url.hostname;
    const key = networkKeyForTab(tabId);
    chrome.storage.local.get([key], (result) => {
      const map = result[key] || {};
      if (!map[host]) map[host] = { count: 0, last_seen: Date.now(), urls: [] };
      map[host].count++;
      map[host].last_seen = Date.now();
      if (map[host].urls.length < 20) map[host].urls.push(details.url);
      const obj = {}; obj[key] = map;
      chrome.storage.local.set(obj, () => { chrome.runtime.sendMessage({ type: 'networkUpdated', tabId, host, entry: map[host] }); });
    });
  } catch(e){}
}, { urls: ["<all_urls>"] });

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  const tabId = details.tabId;
  const key = networkKeyForTab(tabId);
  const obj = {}; obj[key] = {};
  chrome.storage.local.set(obj);
  chrome.tabs.sendMessage(tabId, { type: 'rescanPage' }, () => {});
  chrome.storage.local.get([`page_${tabId}`], (result) => {
    const previousUrl = result[`page_${tabId}`];
    if (previousUrl && previousUrl !== details.url) chrome.tabs.sendMessage(tabId, { type: 'redirectDetected', from: previousUrl, to: details.url });
    const p = {}; p[`page_${tabId}`] = details.url; chrome.storage.local.set(p);
  });
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === 'pageAnalysis') {
    const tabId = sender.tab?.id;
    if (tabId) {
      pageAnalyses[tabId] = msg.analysis;
      chrome.storage.local.set({ [`analysis_${tabId}`]: msg.analysis });
      updateBadge(tabId, msg.analysis.riskScore);
      if (msg.analysis.riskScore > 50) {
        chrome.notifications.create({ type: 'basic', iconUrl: 'icons/icon48.png', title: '🛡️ High Risk Site Detected', message: `${msg.analysis.hostname}\nRisk: ${msg.analysis.riskScore}`, priority: 2 });
      }
    }
    sendResponse({ success: true });
    return true;
  }

  if (msg.type === 'getPageAnalysis') {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tab = tabs[0];
      if (tab && pageAnalyses[tab.id]) sendResponse({ analysis: pageAnalyses[tab.id] });
      else chrome.storage.local.get([`analysis_${tab?.id}`], (res) => sendResponse({ analysis: res[`analysis_${tab?.id}`] || null }));
    });
    return true;
  }

  if (msg.type === 'localAnalyze') {
    (async () => {
      try {
        const bytes = new Uint8Array(msg.data);
        const text = new TextDecoder().decode(bytes);
        try { const parsed = JSON.parse(text); const report = analyzeManifestFull(parsed); sendResponse({ report }); }
        catch(e){ sendResponse({ error: 'File is not JSON manifest. For ZIP analysis, use server upload.' }); }
      } catch(err){ sendResponse({ error: err.message }); }
    })();
    return true;
  }

  if (msg.type === 'toggleMonitoring') {
    if (msg.feature === 'downloads') downloadMonitoring = !!msg.enabled;
    if (msg.feature === 'network') networkMonitoring = !!msg.enabled;
    sendResponse({ success: true });
    return;
  }

  if (msg.type === 'getConnections') {
    const [tab] = [] ;
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tab = tabs[0];
      const key = tab ? networkKeyForTab(tab.id) : null;
      if (!key) { sendResponse({}); return; }
      chrome.storage.local.get([key], (res) => sendResponse(res[key] || {}));
    });
    return true;
  }

  if (msg.type === 'approveDownload') { chrome.downloads.resume(msg.downloadId); sendResponse({ success: true }); return; }
  if (msg.type === 'cancelDownload') { chrome.downloads.cancel(msg.downloadId); sendResponse({ success: true }); return; }
});

function analyzeManifestFull(manifest) {
  const allPerms = [...(manifest.permissions || []), ...(manifest.optional_permissions || []), ...(manifest.host_permissions || [])];
  let permScore = 0; const suspicious = [];
  for (const p of allPerms) { const weight = PERMISSION_WEIGHTS[p] || 5; permScore += weight; if (typeof p === 'string' && (p.includes('cookies')||p.includes('webRequest')||p.includes('downloads')||p.includes('history'))) suspicious.push(p); }
  const hosts = extractHosts(manifest); let hostScore = 0; hosts.forEach(host=>{ if (['.ru','.tk','.xyz','.cf','.ga','.ml'].some(tld=>host.endsWith(tld))) hostScore+=15; if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) hostScore+=20; if (['track','analytics','pixel'].some(kw=>host.includes(kw))) hostScore+=10; });
  const csMatches = manifest.content_scripts?manifest.content_scripts.flatMap(cs=>cs.matches||[]):[];
  const overall = Math.min(100, permScore + hostScore); const riskLevel = overall <=25 ? 'Low' : overall <=50 ? 'Moderate' : 'High';
  return { name: manifest.name || 'Unknown', version: manifest.version || 'Unknown', manifest_version: manifest.manifest_version, permissions_count: allPerms.length, permissions: allPerms, suspicious_permissions: suspicious, permission_score: permScore, host_permissions: manifest.host_permissions || [], content_script_matches: csMatches, hosts_detected: hosts, host_score: hostScore, risk_score: overall, risk_level: riskLevel, analysis_date: new Date().toISOString() };
}

function extractHosts(manifest){ const hosts = new Set(); (manifest.host_permissions||[]).forEach(pattern=>{ const match = pattern.match(/https?:\/\/([^\/\*]+)/); if (match) hosts.add(match[1]); }); (manifest.content_scripts||[]).forEach(cs=>{ (cs.matches||[]).forEach(pattern=>{ const match = pattern.match(/https?:\/\/([^\/\*]+)/); if (match) hosts.add(match[1]); }); }); return Array.from(hosts); }

function updateBadge(tabId, riskScore){
  const color = riskScore <= 25 ? '#22c55e' : riskScore <= 50 ? '#f59e0b' : '#ef4444';
  try { chrome.action.setBadgeBackgroundColor({ color: color, tabId }); chrome.action.setBadgeText({ text: riskScore > 0 ? Math.min(99, riskScore).toString() : '', tabId }); } catch(e) {}
}
