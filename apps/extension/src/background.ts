import { APP_ORIGIN, APP_ORIGINS, API_BASE } from './constants';
import { handleSession, setPendingCredential, getPendingCredential, setConfig } from './storage';
import type { PendingCredential } from './types';

function extApi(): any {
  const g: any = globalThis as any;
  return g.browser ?? g.chrome;
}

const api = extApi();

let sessionQueue: Promise<unknown> = Promise.resolve();
function sessionAction(action: string, value?: unknown) {
  const result = sessionQueue.then(() => handleSession(action, value));
  sessionQueue = result.catch(() => {});
  return result;
}
api.alarms.onAlarm.addListener((alarm: { name: string }) => {
  if (alarm.name === 'vc_auto_lock') void sessionAction('check');
});
void sessionAction('check');

async function getActiveTab(): Promise<{ id: number; url?: string } | null> {
  return new Promise((resolve) => {
    api.tabs.query({ active: true, currentWindow: true }, (tabs: any[]) => {
      const id = tabs?.[0]?.id;
      resolve(typeof id === 'number' ? tabs[0] : null);
    });
  });
}

async function sendToActiveTab(message: any): Promise<any> {
  const tab = await getActiveTab();
  if (!tab) return { ok: false, error: 'No active tab' };

  if (message.type === 'VC_FILL' && (!tab.url || new URL(tab.url).origin !== message.origin)) {
    return { ok: false, error: 'Active site changed. Reopen the popup.' };
  }
  return new Promise((resolve) => {
    api.tabs.sendMessage(tab.id, message, { frameId: 0 }, (res: any) => {
      const err = api.runtime?.lastError;
      if (err) resolve({ ok: false, error: err.message ?? String(err) });
      else resolve(res ?? { ok: true });
    });
  });
}

api.runtime.onMessage.addListener((msg: any, sender: any, sendResponse: (v: any) => void) => {
  (async () => {
    if (msg?.type === 'VC_SESSION') {
      if (sender.url !== api.runtime.getURL('popup.html')) throw new Error('Untrusted session request');
      const result = await sessionAction(msg.action, msg.value);
      sendResponse({ ok: true, result });
      return;
    }

    if (msg?.type === 'VC_SET_TOKEN') {
      if (!sender.url || !APP_ORIGINS.includes(new URL(sender.url).origin)) {
        sendResponse({ ok: false, error: 'Untrusted token source' });
        return;
      }
      const t = typeof msg.token === 'string' ? msg.token : '';
      if (t) {
        const apiBase = new URL(sender.url).origin === APP_ORIGIN ? API_BASE : 'http://127.0.0.1:4000';
        await setConfig({ token: t, apiBase });
        await sessionAction('check');
      }
      sendResponse({ ok: true });
      return;
    }

    if (msg?.type === 'VC_STORE_PENDING') {
      const p = msg.payload as PendingCredential;
      await setPendingCredential(p);
      sendResponse({ ok: true });
      return;
    }

    if (sender.url !== api.runtime.getURL('popup.html')) throw new Error('Popup access required');

    if (msg?.type === 'VC_GET_PENDING') {
      const p = await getPendingCredential();
      sendResponse({ ok: true, pending: p });
      return;
    }

    if (msg?.type === 'VC_FILL_ACTIVE_TAB') {
      if (!await sessionAction('read')) throw new Error('Unlock the vault before filling');
      sendResponse(await sendToActiveTab({ type: 'VC_FILL', origin: msg.origin, payload: msg.payload }));
      return;
    }

    if (msg?.type === 'VC_INSERT_PASSWORD') {
      sendResponse(await sendToActiveTab({ type: 'VC_INSERT_PASSWORD', payload: msg.payload }));
      return;
    }

    if (msg?.type === 'VC_GET_PAGE_STATE') {
      sendResponse(await sendToActiveTab({ type: 'VC_PAGE_STATE' }));
      return;
    }

    sendResponse({ ok: false, error: 'Unknown message' });
  })().catch((e) => sendResponse({ ok: false, error: e?.message ?? String(e) }));
  return true;
});
