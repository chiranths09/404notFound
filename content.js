(function() {
  'use strict';
  const HOMOGLYPHS = { 'а':'a','е':'e','о':'o','р':'p','с':'c','у':'y','х':'x','і':'i','ј':'j','ѕ':'s','һ':'h','ԁ':'d','ɡ':'g','ο':'o','ϲ':'c' };
  function detectHomoglyph(url){ const hostname = new URL(url).hostname; const detected=[]; for(let i=0;i<hostname.length;i++){ const c=hostname[i]; if(HOMOGLYPHS[c]) detected.push({char:c,position:i,spoofs:HOMOGLYPHS[c],context:hostname.substring(Math.max(0,i-3),Math.min(hostname.length,i+4))}); } if(hostname.includes('xn--')) detected.push({type:'punycode',hostname:hostname,warning:'Internationalized domain detected'}); return detected; }
  function analyzeSuspiciousTLDs(url){ const suspicious=['.ru','.tk','.xyz','.cf','.ga','.ml','.gq','.top','.work']; const hostname=new URL(url).hostname; return suspicious.filter(tld=>hostname.endsWith(tld)); }
  function detectTrackers(url){ const trackerKeywords=['track','tracker','analytics','mixpanel','segment','amplitude','gtag','pixel','beacon','telemetry']; const urlLower=url.toLowerCase(); return trackerKeywords.filter(kw=>urlLower.includes(kw)); }
  function isIPAddress(hostname){ return /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname); }
  function hasLongRandomSubstring(hostname){ const parts=hostname.split('.'); for(const part of parts){ if(part.length>15){ const vowels=(part.match(/[aeiou]/gi)||[]).length; const ratio=vowels/part.length; if(ratio<0.2) return {detected:true,substring:part,ratio}; } } return {detected:false}; }
  function scanCurrentPage(){
    const currentUrl=window.location.href; const hostname=window.location.hostname;
    const analysis={ url:currentUrl, hostname:hostname, timestamp:new Date().toISOString(), homoglyphs:detectHomoglyph(currentUrl), suspiciousTLDs:analyzeSuspiciousTLDs(currentUrl), trackers:detectTrackers(currentUrl), isIP:isIPAddress(hostname), randomSubstring:hasLongRandomSubstring(hostname), headers:{}, externalConnections:[] };
    const resources=document.querySelectorAll('script[src], link[href], img[src], iframe[src]'); const externalHosts=new Set();
    resources.forEach(el=>{ const src=el.src||el.href; if(src && src.startsWith('http')){ try{ const u=new URL(src); if(u.hostname!==hostname) externalHosts.add(u.hostname); }catch(e){} } });
    analysis.externalConnections=Array.from(externalHosts);
    let riskScore=0; if(analysis.homoglyphs.length>0) riskScore+=40; if(analysis.suspiciousTLDs.length>0) riskScore+=30; if(analysis.trackers.length>0) riskScore+=10; if(analysis.isIP) riskScore+=25; if(analysis.randomSubstring.detected) riskScore+=20; if(analysis.externalConnections.length>10) riskScore+=15;
    analysis.riskScore=Math.min(100,riskScore); analysis.riskLevel = riskScore <= 25 ? 'Low' : riskScore <= 50 ? 'Moderate' : 'High';
    chrome.runtime.sendMessage({ type: 'pageAnalysis', analysis: analysis });
    if(analysis.riskScore>50) showSecurityWarning(analysis);
  }
  function showSecurityWarning(analysis){ const warnings=[]; if(analysis.homoglyphs.length>0) warnings.push('⚠️ Homoglyph attack detected in URL'); if(analysis.suspiciousTLDs.length>0) warnings.push('⚠️ Suspicious domain extension: ' + analysis.suspiciousTLDs.join(', ')); if(analysis.isIP) warnings.push('⚠️ Direct IP address connection'); if(analysis.randomSubstring.detected) warnings.push('⚠️ Random-looking domain detected'); if(warnings.length>0){ chrome.runtime.sendMessage({ type:'showNotification', title:'🛡️ Security Alert', message:warnings.join('\n'), data:analysis }); } }
  const observer=new MutationObserver(()=>{ clearTimeout(window.pageAnalysisTimeout); window.pageAnalysisTimeout=setTimeout(scanCurrentPage,2000); });
  observer.observe(document.body,{ childList:true, subtree:true });
  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded', scanCurrentPage); else scanCurrentPage();
  chrome.runtime.onMessage.addListener((msg,sender,sendResponse)=>{ if(msg.type==='rescanPage'){ scanCurrentPage(); sendResponse({success:true}); } });
})();