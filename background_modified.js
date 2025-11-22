
// Background service worker with blocklist support (modified + additions)
// Original functionality preserved. Additions:
// - Persist tabState and generate reports on tab close
// - Attempt JSON download of reports
// - Use alarms to persist in-memory state (MV3 friendly)
// - Track downloads and associate with tabState
// - Provide unified message handlers without removing existing handlers

let pageAnalyses = {};
let downloadMonitoring = true;
let networkMonitoring = true;
const MALICIOUS_EXTENSIONS = ['.exe','.bat','.cmd','.scr','.pif','.vbs','.js','.jar','.msi','.sh','.ps1'];
const blocklist = [
  "badexample.com",
  "malicious.test",
  "phishingsite.example"
];

// === NEW: report & tab state management ===
const tabState = {}; // in-memory per-tab monitoring state
// tabState[tabId] = { hostname, startTime, allowProceed, data: { externalHosts:Set, trackers:Set, scripts:Set, forms:[], cookies:[], downloads:[], redirects:[], lastSeen } }

function networkKeyForTab(tabId){ return `network_tab_${tabId}`; }
function updateBadge(tabId, riskScore){
  const color = riskScore <= 25 ? '#22c55e' : riskScore <= 50 ? '#f59e0b' : '#ef4444';
  try {
    chrome.action.setBadgeBackgroundColor({ color: color, tabId });
    chrome.action.setBadgeText({ text: riskScore>0?Math.min(99,riskScore).toString() : '', tabId });
    chrome.action.setTitle({ tabId, title: `Risk: ${riskScore}` });
  } catch(e){}
}

// === Helper: Persist & Restore tabState to storage for MV3 lifecycle ===
function persistTabStateToStorage(){
  try{
    const serial = {};
    for(const tabId in tabState){
      const s = tabState[tabId];
      serial[tabId] = {
        hostname: s.hostname,
        startTime: s.startTime,
        allowProceed: !!s.allowProceed,
        data: {
          externalHosts: Array.from(s.data.externalHosts || []),
          trackers: Array.from(s.data.trackers || []),
          scripts: Array.from(s.data.scripts || []),
          forms: s.data.forms || [],
          cookies: s.data.cookies || [],
          downloads: s.data.downloads || [],
          redirects: s.data.redirects || [],
          lastSeen: s.data.lastSeen || Date.now()
        }
      };
    }
    chrome.storage.local.set({ __bpa_tab_state: serial });
  }catch(e){}
}

function restoreTabStateFromStorage(callback){
  chrome.storage.local.get(['__bpa_tab_state'], (res) => {
    const serial = res.__bpa_tab_state || {};
    for(const tabId in serial){
      try{
        const s = serial[tabId];
        tabState[tabId] = {
          hostname: s.hostname,
          startTime: s.startTime,
          allowProceed: !!s.allowProceed,
          data: {
            externalHosts: new Set(s.data.externalHosts || []),
            trackers: new Set(s.data.trackers || []),
            scripts: new Set(s.data.scripts || []),
            forms: s.data.forms || [],
            cookies: s.data.cookies || [],
            downloads: s.data.downloads || [],
            redirects: s.data.redirects || [],
            lastSeen: s.data.lastSeen || Date.now()
          }
        };
      }catch(e){}
    }
    if(typeof callback === 'function') callback();
  });
}

// === Helper: Save report to storage and attempt to download JSON ===
function saveReport(report){
  try{
    chrome.storage.local.get(['reports'], (res) => {
      const arr = res.reports || [];
      arr.unshift(report);
      chrome.storage.local.set({ reports: arr }, () => {});
    });

    // Attempt to download report immediately as a JSON file (data URL)
    const filename = `security-report-${report.hostname.replace(/[:\/\\?%*|"<> ]/g,"_")}-${Date.now()}.json`;
    const dataUrl = 'data:application/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(report, null, 2));
    chrome.downloads.download({ url: dataUrl, filename: filename, conflictAction: 'uniquify' }, () => {});
    // notify user
    chrome.notifications.create(report.id || ('report_' + Date.now()), { type:'basic', iconUrl:'icons/icon48.png', title:'Security report ready', message:`Report for ${report.hostname} saved.` });
  }catch(e){}
}

// create periodic alarm to persist tabState (helps MV3)
chrome.alarms.create('bpa_persist', { periodInMinutes: 1 });
chrome.alarms.onAlarm.addListener(alarm => {
  if(alarm && alarm.name === 'bpa_persist') persistTabStateToStorage();
});

// === simple meta analysis for downloads (existing) ===
function analyzeDownloadMeta(download){
  const analysis = { id: download.id, filename: download.filename||'', url: download.url||'', fileSize:download.fileSize||0, riskScore:0, risks:[] };
  try{
    const u = new URL(analysis.url);
    if(/^(\d{1,3}\.){3}\d{1,3}$/.test(u.hostname)){ analysis.riskScore+=25; analysis.risks.push('Download from IP address'); }
    const ext = (analysis.filename.match(/\.[^.]+$/)||[''])[0].toLowerCase();
    if(MALICIOUS_EXTENSIONS.includes(ext)){ analysis.riskScore+=40; analysis.risks.push('Executable extension: '+ext); }
    const suspiciousTLDs = ['.ru','.tk','.xyz','.cf','.ga','.ml','.gq'];
    if(suspiciousTLDs.some(t=>u.hostname.endsWith(t))){ analysis.riskScore+=30; analysis.risks.push('Suspicious TLD'); }
    if(u.protocol!=='https:'){ analysis.riskScore+=15; analysis.risks.push('Insecure HTTP'); }
  }catch(e){ analysis.riskScore+=10; analysis.risks.push('Invalid URL'); }
  analysis.riskLevel = analysis.riskScore<=25?'Low':analysis.riskScore<=50?'Moderate':'High';
  return analysis;
}

// downloads handling (existing) + associate download with tabState when possible
const pendingDownloads = {};
chrome.downloads.onCreated.addListener(async (downloadItem) => {
  if(!downloadMonitoring) return;
  const meta = analyzeDownloadMeta(downloadItem);
  chrome.storage.local.set({[`download_${downloadItem.id}`]: meta});
  // associate with tabState if tabId present
  if(typeof downloadItem.tabId === 'number' && tabState[downloadItem.tabId]){
    tabState[downloadItem.tabId].data.downloads.push({ id: downloadItem.id, filename: downloadItem.filename, url: downloadItem.url, meta });
  }
  if(meta.riskScore > 50){
    try{ await chrome.downloads.pause(downloadItem.id); }catch(e){}
    pendingDownloads[downloadItem.id] = meta;
    chrome.notifications.create(`download_${downloadItem.id}`, { type:'basic', iconUrl:'icons/icon48.png', title:'Download paused - review', message: `Paused: ${meta.filename || meta.url}`, buttons:[{title:'Continue'},{title:'Cancel'}], requireInteraction:true });
  }
});

chrome.notifications.onButtonClicked.addListener((notifId, btnIdx) => {
  if(!notifId || !notifId.startsWith('download_')) return;
  const id = parseInt(notifId.split('_')[1],10);
  if(btnIdx===0) chrome.downloads.resume(id);
  else chrome.downloads.cancel(id);
  chrome.notifications.clear(notifId);
  if(pendingDownloads[id]) delete pendingDownloads[id];
});

// per-tab network mapping (existing)
chrome.webRequest.onBeforeRequest.addListener((details) => {
  if(details.tabId === -1) return;
  const tabId = details.tabId;
  try{
    const u = new URL(details.url);
    const host = u.hostname;
    const key = networkKeyForTab(tabId);
    chrome.storage.local.get([key], (res) => {
      const map = res[key] || {};
      if(!map[host]) map[host] = { count:0, last_seen: Date.now(), urls: [] };
      map[host].count++;
      map[host].last_seen = Date.now();
      if(map[host].urls.length < 30) map[host].urls.push(details.url);
      const obj = {}; obj[key] = map;
      chrome.storage.local.set(obj, () => {});
    });
    // Also record to in-memory tabState if present
    if(tabState[tabId]) tabState[tabId].data.externalHosts.add(host);
  }catch(e){}
}, { urls: ["<all_urls>"] });

// navigation - check blocklist and send rescan message (existing)
chrome.webNavigation.onCommitted.addListener((details) => {
  if(details.frameId !== 0) return;
  const tabId = details.tabId;
  const url = details.url || '';
  try {
    const u = new URL(url);
    const hostname = u.hostname;
    // reset network map
    const key = networkKeyForTab(tabId);
    const obj = {}; obj[key] = {}; chrome.storage.local.set(obj);
    // blocklist check
    if(blocklist.some(h => hostname === h || hostname.endsWith('.'+h))){
      // store blocked info
      chrome.storage.local.set({[`blocked_tab_${tabId}`]: { blocked:true, hostname, originalUrl: url }});
      // initialize tabState for reporting
      tabState[tabId] = {
        hostname,
        startTime: Date.now(),
        allowProceed: false,
        data: {
          externalHosts: new Set(),
          trackers: new Set(),
          scripts: new Set(),
          forms: [],
          cookies: [],
          downloads: [],
          redirects: [],
          lastSeen: Date.now()
        }
      };
      // navigate to internal blocked page
      chrome.tabs.update(tabId, { url: chrome.runtime.getURL('blocked.html') });
      return;
    } else {
      // clear any previous block for tab
      chrome.storage.local.remove([`blocked_tab_${tabId}`]);
    }
    // send rescan message to content script (content script is injected via manifest)
    chrome.tabs.sendMessage(tabId, { type: 'rescanPage' }, ()=>{});
    const p = {}; p[`page_${tabId}`] = url; chrome.storage.local.set(p);
  } catch(e){}
});

// messages from content/popup (existing) + expanded handling for reports
chrome.runtime.onMessage.addListener((msg,sender,sendResponse) => {
  // existing pageAnalysis handler
  if(msg.type === 'pageAnalysis'){
    const tabId = sender.tab?.id;
    if(tabId){
      pageAnalyses[tabId] = msg.analysis;
      chrome.storage.local.set({[`analysis_${tabId}`]: msg.analysis});
      updateBadge(tabId, msg.analysis.riskScore);
      if(msg.analysis.riskScore > 50) chrome.notifications.create({ type:'basic', iconUrl:'icons/icon48.png', title:'High risk site', message:`${msg.analysis.hostname} Risk: ${msg.analysis.riskScore}` });
    }
    sendResponse({success:true});
    return true;
  }

  // existing getPageAnalysis
  if(msg.type === 'getPageAnalysis'){
    chrome.tabs.query({ active:true, currentWindow:true }, (tabs) => {
      const tab = tabs[0];
      if(tab && pageAnalyses[tab.id]) sendResponse({ analysis: pageAnalyses[tab.id] });
      else chrome.storage.local.get([`analysis_${tab?.id}`], (res) => sendResponse({ analysis: res[`analysis_${tab?.id}`] || null }));
    });
    return true;
  }

  // existing getConnections
  if(msg.type === 'getConnections'){
    chrome.tabs.query({ active:true, currentWindow:true }, (tabs) => {
      const tab = tabs[0];
      const key = tab ? networkKeyForTab(tab.id) : null;
      if(!key){ sendResponse({}); return; }
      chrome.storage.local.get([key], (res) => sendResponse(res[key] || {}));
    });
    return true;
  }

  // respond to blocked info requests from blocked.html (kept)
  if(msg.type === 'requestBlockedInfo'){
    chrome.tabs.query({active:true,currentWindow:true}, (tabs)=>{
      const tab = tabs[0];
      if(!tab) return sendResponse(null);
      chrome.storage.local.get([`blocked_tab_${tab.id}`], (res)=>{
        sendResponse(res[`blocked_tab_${tab.id}`] || null);
      });
    });
    return true;
  }

  // NEW: proceed decision from blocked.html -> mark allowProceed and remove blocked flag, keep tabState
  if(msg.type === 'proceedToSite'){
    const tabId = sender.tab?.id;
    if(typeof tabId === 'number' && tabState[tabId]){
      tabState[tabId].allowProceed = true;
    }
    // clear blocked storage and navigate back to original URL if present
    chrome.storage.local.get([`blocked_tab_${tabId}`], (res)=>{
      const info = res[`blocked_tab_${tabId}`];
      if(info && info.originalUrl){
        chrome.storage.local.remove([`blocked_tab_${tabId}`], ()=>{
          chrome.tabs.update(tabId, { url: info.originalUrl });
        });
      }
    });
    sendResponse({ok:true});
    return true;
  }

  // NEW: request to fetch all reports
  if(msg.type === 'getReportsList'){
    chrome.storage.local.get(['reports'], (res)=>{
      sendResponse({ reports: res.reports || [] });
    });
    return true;
  }

  // NEW: delete a report by id
  if(msg.type === 'deleteReport'){
    const idToDelete = msg.id;
    chrome.storage.local.get(['reports'], (res)=>{
      const arr = res.reports || [];
      const filtered = arr.filter(r=>r.id !== idToDelete);
      chrome.storage.local.set({ reports: filtered }, ()=> sendResponse({ ok:true }));
    });
    return true;
  }

  // other messages fall through
  return false;
});

// respond to blocked info requests (duplicate-safe, kept)
chrome.runtime.onMessage.addListener((msg,sender,sendResponse)=>{
  if(msg.type === 'requestBlockedInfo'){
    chrome.tabs.query({active:true,currentWindow:true}, (tabs)=>{
      const tab = tabs[0];
      if(!tab) return sendResponse(null);
      chrome.storage.local.get([`blocked_tab_${tab.id}`], (res)=>{
        sendResponse(res[`blocked_tab_${tab.id}`] || null);
      });
    });
    return true;
  }
});

// === NEW: generate report when tab is closed or removed ===
chrome.tabs.onRemoved.addListener((tabId, removeInfo) => {
  if(tabState[tabId]){
    const st = tabState[tabId];
    const durationMs = Date.now() - (st.startTime || Date.now());
    const report = {
      id: "report_" + Date.now(),
      hostname: st.hostname,
      startTime: st.startTime,
      endTime: Date.now(),
      durationSeconds: Math.round(durationMs/1000),
      externalHosts: Array.from(st.data.externalHosts),
      trackers: Array.from(st.data.trackers),
      scripts: Array.from(st.data.scripts),
      forms: st.data.forms,
      cookies: st.data.cookies,
      downloads: st.data.downloads,
      redirects: st.data.redirects,
      note: st.allowProceed ? "User proceeded to site" : "User did not proceed (interstitial or left)",
      createdAt: Date.now()
    };
    // persist and download
    saveReport(report);
    // cleanup
    delete tabState[tabId];
    // also remove any blocked flag
    chrome.storage.local.remove([`blocked_tab_${tabId}`]);
  }
});

// ensure downloads created are associated if possible (duplicate-safe)
chrome.downloads.onCreated.addListener((downloadItem) => {
  try{
    const tid = downloadItem.tabId;
    if(typeof tid === 'number' && tabState[tid]){
      tabState[tid].data.downloads.push({ id: downloadItem.id, filename: downloadItem.filename, url: downloadItem.url, when: Date.now() });
    }
  }catch(e){}
});

// track redirects via webRequest
chrome.webRequest.onBeforeRedirect.addListener((details) => {
  try{
    if(details.tabId && tabState[details.tabId]) tabState[details.tabId].data.redirects.push({ from: details.url, statusCode: details.statusCode, time: Date.now() });
  }catch(e){}
}, { urls: ["<all_urls>"] });

// restore tabState at startup
restoreTabStateFromStorage();
