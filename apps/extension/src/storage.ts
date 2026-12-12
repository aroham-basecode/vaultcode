import type { PendingCredential, StoredConfig } from './types';
import { API_BASE } from './constants';

type StorageArea = {
  get(keys?: string | string[] | Record<string, unknown> | null): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
};

function extApi(): any {
  const g: any = globalThis as any;
  return g.browser ?? g.chrome;
}

function storageLocal(): StorageArea {
  const api = extApi()?.storage?.local;
  return {
    get: (keys) => new Promise((resolve) => api.get(keys as any, (res: any) => resolve(res ?? {}))),
    set: (items) => new Promise((resolve) => api.set(items as any, () => resolve())),
    remove: (keys) => new Promise((resolve) => api.remove(keys as any, () => resolve())),
  };
}

function storageSession(): StorageArea | null {
  const api = extApi()?.storage?.session;
  if (!api) return null;
  return {
    get: (keys) => new Promise((resolve) => api.get(keys as any, (res: any) => resolve(res ?? {}))),
    set: (items) => new Promise((resolve) => api.set(items as any, () => resolve())),
    remove: (keys) => new Promise((resolve) => api.remove(keys as any, () => resolve())),
  };
}

const CFG_KEY = 'vc_cfg';
const PENDING_KEY = 'vc_pending_credential';
const MASTER_KEY = 'vc_master_session';

export async function getConfig(): Promise<StoredConfig | null> {
  const res = await storageLocal().get(CFG_KEY);
  const v = (res[CFG_KEY] as StoredConfig | undefined) ?? null;
  const token = typeof v?.token === 'string' ? v.token : '';
  if (!token) return null;
  const apiBase = typeof v?.apiBase === 'string' && v.apiBase ? v.apiBase : API_BASE;
  return { apiBase, token };
}

export async function setConfig(cfg: StoredConfig): Promise<void> {
  await storageLocal().set({ [CFG_KEY]: cfg });
}

export async function clearConfig(): Promise<void> {
  await storageLocal().remove(CFG_KEY);
}

export async function getPendingCredential(): Promise<PendingCredential | null> {
  await storageLocal().remove(PENDING_KEY);
  const res = await storageSession()?.get(PENDING_KEY);
  return (res?.[PENDING_KEY] as PendingCredential | undefined) ?? null;
}

export async function setPendingCredential(p: PendingCredential): Promise<void> {
  const session = storageSession();
  if (!session) throw new Error('Session storage is required to save a pending login');
  await storageLocal().remove(PENDING_KEY);
  await session.set({ [PENDING_KEY]: p });
}

export async function clearPendingCredential(): Promise<void> {
  await storageSession()?.remove(PENDING_KEY);
  await storageLocal().remove(PENDING_KEY);
}

const alarmName = 'vc_auto_lock';

export async function getLockMinutes(): Promise<number> {
  const value = (await storageLocal().get('vc_lock_minutes')).vc_lock_minutes;
  return value === 1 || value === 15 ? value : 5;
}

// Only the background worker writes the unlock session and its alarm.
export async function handleSession(action: string, value?: unknown) {
  const session = storageSession();
  if (!session) throw new Error('Browser session storage is unavailable');
  const stored = (await session.get(MASTER_KEY))[MASTER_KEY] as { password?: string; until?: number; token?: string; apiBase?: string } | undefined;
  const config = await getConfig();
  const active = config && stored?.until && stored.until > Date.now()
    && stored.token === config.token && stored.apiBase === config.apiBase ? stored.password : null;
  if (action === 'unlock' && !config) throw new Error('Connect an account before unlocking');
  if (action === 'minutes') {
    if (value !== 1 && value !== 5 && value !== 15) throw new Error('Invalid lock interval');
    await storageLocal().set({ vc_lock_minutes: value });
  }
  const password = action === 'unlock' && typeof value === 'string' ? value : active;
  if (!password || action === 'lock') {
    await session.remove(MASTER_KEY);
    await extApi().alarms.clear(alarmName);
    return null;
  }
  if (['unlock', 'activity', 'minutes'].includes(action)) {
    const until = Date.now() + await getLockMinutes() * 60000;
    await session.set({ [MASTER_KEY]: { password, until, token: config?.token, apiBase: config?.apiBase } });
    await extApi().alarms.create(alarmName, { when: until });
  }
  return action === 'read' ? password : true;
}

export async function sessionCommand(action: string, value?: unknown) {
  const response = await extApi().runtime.sendMessage({ type: 'VC_SESSION', action, value });
  if (!response?.ok) throw new Error(response?.error || 'Session unavailable');
  return response.result;
}

export const getMasterPasswordSession = (): Promise<string | null> => sessionCommand('read');
export const setMasterPasswordSession = (password: string | null) =>
  sessionCommand(password ? 'unlock' : 'lock', password);
