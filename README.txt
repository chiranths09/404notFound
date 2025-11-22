Browser Privacy Analyzer - Fixed MV3 bundle
This package contains a working Chrome MV3 extension for local testing and submission.

Files included:
- manifest.json
- background.js (service worker)
- content.js (content script)
- popup.html (MV3-safe popup)
- popup.js (popup logic)
- analyzer_local.js (helper utilities)
- icons/ (icon16, icon48, icon128)

Installation:
1. Open chrome://extensions
2. Toggle Developer mode ON
3. Click 'Load unpacked' and select the folder extracted from this zip
4. Reload extension and test on websites

Notes:
- No external CDN scripts are used (CSP compatible)
- Service worker will update badge and persist per-tab network maps in chrome.storage.local
- Downloads are paused when high-risk based on extension logic
