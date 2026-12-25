const HOME = 'https://web.whatsapp.com/';

async function guard(tab) {
  const url = tab.pendingUrl || tab.url;
  if (!url || url.startsWith(HOME)) return;
  const tabs = await chrome.tabs.query({});
  if (tabs.length > 1) await chrome.tabs.remove(tab.id).catch(() => {});
}

chrome.tabs.onCreated.addListener(guard);
chrome.tabs.onUpdated.addListener((id, change, tab) => { if (change.url) guard(tab); });
