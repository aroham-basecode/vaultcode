"use client";

import { useEffect, useMemo, useState, useRef, useCallback } from 'react';
import { apiForgotPassword, apiGetVault, apiLogin, apiPutVault, apiRegister, apiResetPassword } from '../lib/api';
import type { EncryptedVaultV1, VaultBlobV1, VaultItem } from '../lib/vault';
import { createEmptyVault, decryptVault, encryptVault } from '../lib/vault';
import { ZipWriter, BlobWriter, TextReader } from '@zip.js/zip.js';

const TOKEN_KEY = 'pm_token_v1';
const THEME_KEY = 'vc_theme';

function getTheme(): 'light' | 'dark' {
  try {
    const t = document.documentElement.dataset.theme;
    return t === 'light' ? 'light' : 'dark';
  } catch {
    return 'dark';
  }
}

function setTheme(next: 'light' | 'dark') {
  try {
    document.documentElement.dataset.theme = next;
    window.localStorage.setItem(THEME_KEY, next);
  } catch {}
}

function nowIso(): string {
  return new Date().toISOString();
}

function formatDateShort(iso: string | undefined): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: '2-digit' });
}

const groupRules: [string, RegExp][] = [
  ['Clients', /\bclients?\b/],
  ['Banking', /\b(bank|banking|hdfc\w*|icici\w*|sbi|axisbank|kotak|paytm|phonepe|gpay|upi|wallet|transferwise|wise|paypal|stripe|razorpay|payoneer)\b/],
  ['Google', /\b(google\w*|gmail|g suite|youtube|youtu\.be|blogger|firebase)\b/],
  ['Social', /\b(facebook|instagram|whatsapp|meta|twitter|x\.com|linkedin|reddit|telegram|pinterest|discord|snapchat)\b/],
  ['WordPress', /\b(wordpress|wp-admin|wp-login|woocommerce)\b/],
  ['Hosting', /\b(aws|amazonaws|azure|gcp|cloud|cloudflare|digitalocean|hostinger|cpanel|server|ssh|vps|godaddy|namecheap|vercel|netlify|plesk|bluehost)\b/],
  ['Email', /\b(email|mail|webmail|outlook|hotmail|protonmail|yahoomail|imap|smtp)\b/],
  ['Work', /\b(github|gitlab|bitbucket|jira|confluence|atlassian|slack|microsoft|office365|notion|trello|figma|canva|zoom)\b/],
  ['Entertainment', /\b(netflix|primevideo|hotstar|spotify|music|stream)\b/],
  ['Shopping', /\b(shopping|amazon|flipkart|myntra|store|shopify|ebay)\b/],
];

function autoCategoryFor(item: Partial<Pick<VaultItem, 'title' | 'url' | 'host'>>): string {
  // Match only the site and title, never email addresses or URL query parameters.
  let host = item.host || '';
  if (item.url) {
    try {
      host += ' ' + new URL(item.url.includes('://') ? item.url : 'https://' + item.url).hostname;
    } catch {
      // Imported URLs may be incomplete.
    }
  }
  const site = (host + ' ' + (item.title || '')).toLowerCase().replace(/_/g, ' ');
  for (const [group, pattern] of groupRules) {
    if (pattern.test(site)) return group;
  }
  return 'General';
}

function newId() {
  if (typeof crypto !== 'undefined' && 'randomUUID' in crypto) return crypto.randomUUID();
  return `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

function generatePassword(length = 16): string {
  const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*';
  const limit = 256 - (256 % chars.length);
  let password = '';
  while (password.length < length) {
    const bytes = crypto.getRandomValues(new Uint8Array(length - password.length));
    for (const byte of bytes) {
      if (byte < limit) password += chars.charAt(byte % chars.length);
    }
  }
  return password;
}

function parseCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') { cur += '"'; i++; } else inQuotes = !inQuotes;
      continue;
    }
    if (ch === ',' && !inQuotes) { out.push(cur); cur = ''; continue; }
    cur += ch;
  }
  out.push(cur);
  return out.map((s) => s.trim());
}

function parseCsv(text: string): Array<Record<string, string>> {
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length < 2) return [];
  const headers = parseCsvLine(lines[0]!).map((h) => h.replace(/^"|"$/g, ''));
  return lines.slice(1).map((line) => {
    const cols = parseCsvLine(line);
    const row: Record<string, string> = {};
    headers.forEach((k, j) => { row[k] = cols[j] ?? ''; });
    return row;
  });
}

function csvEscape(value: string): string {
  const s = value ?? '';
  if (/[",\n\r]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
  return s;
}

// ── CSV field-mapping types & helpers ─────────────────────────────────────

type FieldMapKey = 'title' | 'username' | 'password' | 'url' | 'host' | 'category';

type FieldMap = Record<FieldMapKey, string>;

const VAULT_FIELDS: { key: FieldMapKey; label: string; hint: string }[] = [
  { key: 'title',    label: 'Title',    hint: 'Site name / service' },
  { key: 'username', label: 'Username', hint: 'Email or login name' },
  { key: 'password', label: 'Password', hint: 'Login password' },
  { key: 'url',      label: 'URL',      hint: 'Login page address' },
  { key: 'host',     label: 'Host',     hint: 'Domain name' },
  { key: 'category', label: 'Group', hint: 'Folder / group (optional)' },
];

function autoDetectFieldMap(headers: string[]): FieldMap {
  const lower = headers.map((h) => h.toLowerCase().trim());
  const pick = (...terms: string[]) =>
    headers[lower.findIndex((h) => terms.some((t) => h.includes(t)))] ?? '';
  return {
    title:    pick('title', 'name', 'site', 'service', 'account name'),
    username: pick('username', 'user name', 'email', 'login', 'user'),
    password: pick('password', 'pass', 'pwd'),
    url:      pick('login url', 'url', 'website', 'web', 'link', 'address'),
    host:     pick('host', 'domain', 'hostname'),
    category: pick('category', 'folder', 'group', 'type', 'tag'),
  };
}

function loginGroup(item: VaultItem) {
  const saved = item.category?.trim();
  if (item.manualGroup || (saved && saved.toLowerCase() !== 'general')) return saved || 'General';
  return autoCategoryFor(item);
}

function buildLoginsCsv(items: VaultItem[], includePasswords = false): string {
  const headers = ['Title', 'Username', 'Password', 'Host', 'Login URL', 'Group'];
  const rows = items
    .filter((i) => i.type === 'login')
    .map((i) => [i.title ?? '', i.username ?? '', includePasswords ? i.password ?? '' : i.password ? '********' : '', i.host ?? '', i.url ?? '', loginGroup(i)]);
  const lines = [headers, ...rows].map((row) => row.map((v) => csvEscape(String(v ?? ''))).join(','));
  return lines.join('\n') + '\n';
}

function downloadText(filename: string, text: string): void {
  const blob = new Blob([text], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

async function downloadZipCsv(filename: string, csvFilename: string, csvText: string, password: string): Promise<void> {
  const writer = new ZipWriter(new BlobWriter('application/zip'), { password, encryptionStrength: 3 });
  await writer.add(csvFilename, new TextReader(csvText));
  const blob = await writer.close();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function getStrength(pw: string): { score: number; label: string; color: string } {
  let score = 0;
  if (pw.length >= 8) score++;
  if (pw.length >= 12) score++;
  if (/[A-Z]/.test(pw)) score++;
  if (/[0-9]/.test(pw)) score++;
  if (/[^A-Za-z0-9]/.test(pw)) score++;
  if (score <= 1) return { score, label: 'Weak', color: 'bg-red-500' };
  if (score <= 2) return { score, label: 'Fair', color: 'bg-orange-400' };
  if (score <= 3) return { score, label: 'Good', color: 'bg-yellow-400' };
  if (score <= 4) return { score, label: 'Strong', color: 'bg-emerald-500' };
  return { score, label: 'Very Strong', color: 'bg-emerald-600' };
}

function useCopy() {
  const [copied, setCopied] = useState<string | null>(null);
  const copy = useCallback((text: string, key: string) => {
    navigator.clipboard.writeText(text).then(() => {
      setCopied(key);
      setTimeout(() => setCopied(null), 1500);
    });
  }, []);
  return { copied, copy };
}

function avatarColor(title: string) {
  const colors = [
    'bg-violet-500', 'bg-blue-500', 'bg-emerald-500', 'bg-orange-500',
    'bg-pink-500', 'bg-cyan-500', 'bg-rose-500', 'bg-indigo-500',
  ];
  let hash = 0;
  for (let i = 0; i < title.length; i++) hash = title.charCodeAt(i) + ((hash << 5) - hash);
  return colors[Math.abs(hash) % colors.length]!;
}

// ── Icons ──────────────────────────────────────────────────────────────────

function IconShield() {
  return (
    <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
    </svg>
  );
}

function IconLock() {
  return (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
      <path d="M7 11V7a5 5 0 0 1 10 0v4" />
    </svg>
  );
}

function IconEye({ off }: { off?: boolean }) {
  return off ? (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94" />
      <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19" />
      <line x1="1" y1="1" x2="23" y2="23" />
    </svg>
  ) : (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
      <circle cx="12" cy="12" r="3" />
    </svg>
  );
}

function IconCopy({ done }: { done?: boolean }) {
  return done ? (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
      <polyline points="20 6 9 17 4 12" />
    </svg>
  ) : (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
    </svg>
  );
}

function IconFolder() {
  return (
    <svg aria-hidden="true" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round">
      <path d="M3 5a1 1 0 0 1 1-1h6l3 3h7a1 1 0 0 1 1 1v11H3z" />
    </svg>
  );
}

function IconTrash() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <polyline points="3 6 5 6 21 6" />
      <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" />
      <path d="M10 11v6" /><path d="M14 11v6" />
      <path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2" />
    </svg>
  );
}

function IconExternalLink() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6" />
      <polyline points="15 3 21 3 21 9" />
      <line x1="10" y1="14" x2="21" y2="3" />
    </svg>
  );
}

function IconChevronDown({ className }: { className?: string }) {
  return (
    <svg className={className} width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <polyline points="6 9 12 15 18 9" />
    </svg>
  );
}

function IconSearch() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="11" cy="11" r="8" /><line x1="21" y1="21" x2="16.65" y2="16.65" />
    </svg>
  );
}

function IconPlus() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
      <line x1="12" y1="5" x2="12" y2="19" /><line x1="5" y1="12" x2="19" y2="12" />
    </svg>
  );
}

function IconWand() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
      <path d="M15 4V2" /><path d="M15 8V6" /><path d="M19 6h2" /><path d="M15 6h-2" />
      <path d="M5 20l14-14" />
      <path d="M7 18l-2 2" />
      <path d="M6 13l5 5" />
    </svg>
  );
}

function IconSun() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v2" /><path d="M12 20v2" /><path d="M4.93 4.93l1.41 1.41" /><path d="M17.66 17.66l1.41 1.41" />
      <path d="M2 12h2" /><path d="M20 12h2" /><path d="M4.93 19.07l1.41-1.41" /><path d="M17.66 6.34l1.41-1.41" />
    </svg>
  );
}

function IconMoon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
      <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79Z" />
    </svg>
  );
}

function IconDownload() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
      <path d="M7 10l5 5 5-5" />
      <path d="M12 15V3" />
    </svg>
  );
}

function IconUpload() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
      <path d="M17 8l-5-5-5 5" />
      <path d="M12 3v12" />
    </svg>
  );
}

function IconLogOut() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
      <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" />
      <path d="M16 17l5-5-5-5" />
      <path d="M21 12H9" />
    </svg>
  );
}

function IconPencil() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 20h9" />
      <path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z" />
    </svg>
  );
}

function IconZap() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
      <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2" />
    </svg>
  );
}

// ── Auth Screen ────────────────────────────────────────────────────────────

function AuthScreen(props: {
  mode: 'login' | 'register';
  setMode: (m: 'login' | 'register') => void;
  email: string;
  setEmail: (v: string) => void;
  password: string;
  setPassword: (v: string) => void;
  error: string | null;
  busy: boolean;
  onSubmit: () => void;
  onToken: (token: string) => void;
}) {
  const [showPw, setShowPw] = useState(false);
  const [fpOpen, setFpOpen] = useState(false);
  const [fpStep, setFpStep] = useState<'request' | 'reset'>('request');
  const [fpEmail, setFpEmail] = useState('');
  const [fpCode, setFpCode] = useState('');
  const [fpNewPw, setFpNewPw] = useState('');
  const [fpBusy, setFpBusy] = useState(false);
  const [fpError, setFpError] = useState<string | null>(null);
  const [theme, setThemeState] = useState<'light' | 'dark'>(() => (typeof document === 'undefined' ? 'dark' : getTheme()));

  function toggleTheme() {
    const next = theme === 'dark' ? 'light' : 'dark';
    setTheme(next);
    setThemeState(next);
  }

  async function handleForgotRequest() {
    setFpError(null);
    if (!fpEmail.trim()) { setFpError('Email required.'); return; }
    setFpBusy(true);
    try {
      await apiForgotPassword(fpEmail.trim());
      setFpStep('reset');
    } catch (e) {
      setFpError(e instanceof Error ? e.message : 'Request failed');
    } finally {
      setFpBusy(false);
    }
  }

  async function handleForgotReset() {
    setFpError(null);
    if (!fpEmail.trim() || !fpCode.trim() || !fpNewPw) { setFpError('Email, code and new password required.'); return; }
    setFpBusy(true);
    try {
      const resp = await apiResetPassword(fpEmail.trim(), fpCode.trim(), fpNewPw);
      window.localStorage.setItem(TOKEN_KEY, resp.token);
      props.onToken(resp.token);
      setFpOpen(false);
      setFpStep('request');
      setFpEmail(''); setFpCode(''); setFpNewPw('');
    } catch (e) {
      setFpError(e instanceof Error ? e.message : 'Reset failed');
    } finally {
      setFpBusy(false);
    }
  }

  if (fpOpen) {
    return (
      <div className="vc-entry min-h-svh text-[var(--vc-text)] flex items-center justify-center p-4">
        <div className="w-full max-w-md">
          <div className="mb-8 flex flex-col items-center">
            <div className="flex h-14 w-14 items-center justify-center rounded-2xl bg-teal-700 text-white shadow-lg shadow-indigo-500/30">
              <IconShield />
            </div>
            <h1 className="mt-4 text-2xl font-bold text-white">VaultCode</h1>
            <p className="mt-1 text-sm text-slate-400">Reset your account password</p>
          </div>

          <div className="rounded-2xl bg-[var(--vc-panel)] border border-[var(--vc-border)] p-6 shadow-2xl">
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="font-semibold text-white">Reset password</div>
                <div className="mt-1 text-xs text-slate-500">
                  {fpStep === 'request' ? 'We will email you a 6-digit code.' : 'Enter the code and choose a new password.'}
                </div>
              </div>
              <button
                type="button"
                className="rounded-lg p-1 text-[var(--vc-muted)] hover:text-[var(--vc-text)] hover:bg-[var(--vc-panel-2)] transition"
                onClick={() => setFpOpen(false)}
                title="Close"
              >
                ✕
              </button>
            </div>

            {fpError && (
              <div className="mt-3 rounded-xl bg-red-500/10 border border-red-500/20 px-4 py-3 text-sm text-red-400">
                {fpError}
              </div>
            )}

            <div className="mt-3 space-y-3">
              <div>
                <label className="text-sm font-medium text-[var(--vc-muted)]">Email</label>
                <input
                  className="mt-1.5 w-full rounded-xl bg-[var(--vc-panel-2)] border border-[var(--vc-border)] px-3 py-2.5 text-sm text-[var(--vc-text)] placeholder:text-[var(--vc-muted-2)] outline-none focus:border-teal-500 focus:ring-1 focus:ring-teal-500/30 transition"
                  value={fpEmail}
                  onChange={(e) => setFpEmail(e.target.value)}
                  placeholder="you@example.com"
                  type="email"
                />
              </div>

              {fpStep === 'reset' && (
                <>
                  <div>
                    <label className="text-sm font-medium text-[var(--vc-muted)]">Code</label>
                    <input
                      className="mt-1.5 w-full rounded-xl bg-[var(--vc-panel-2)] border border-[var(--vc-border)] px-3 py-2.5 text-sm text-[var(--vc-text)] placeholder:text-[var(--vc-muted-2)] outline-none focus:border-teal-500 focus:ring-1 focus:ring-teal-500/30 transition"
                      value={fpCode}
                      onChange={(e) => setFpCode(e.target.value)}
                      placeholder="123456"
                      type="text"
                    />
                  </div>
                  <div>
                    <label className="text-sm font-medium text-[var(--vc-muted)]">New password</label>
                    <input
                      className="mt-1.5 w-full rounded-xl bg-[var(--vc-panel-2)] border border-[var(--vc-border)] px-3 py-2.5 text-sm text-[var(--vc-text)] placeholder:text-[var(--vc-muted-2)] outline-none focus:border-teal-500 focus:ring-1 focus:ring-teal-500/30 transition"
                      value={fpNewPw}
                      onChange={(e) => setFpNewPw(e.target.value)}
                      placeholder="New password"
                      type="password"
                    />
                  </div>
                </>
              )}

              {fpStep === 'request' ? (
                <button
                  type="button"
                  className="w-full rounded-xl bg-teal-700 px-4 py-2.5 text-sm font-semibold text-white hover:bg-teal-800 disabled:opacity-50 transition"
                  disabled={fpBusy}
                  onClick={() => void handleForgotRequest()}
                >
                  {fpBusy ? 'Sending…' : 'Send code'}
                </button>
              ) : (
                <div className="space-y-2">
                  <button
                    type="button"
                    className="w-full rounded-xl bg-teal-700 px-4 py-2.5 text-sm font-semibold text-white hover:bg-teal-800 disabled:opacity-50 transition"
                    disabled={fpBusy}
                    onClick={() => void handleForgotReset()}
                  >
                    {fpBusy ? 'Resetting…' : 'Reset password'}
                  </button>
                  <button
                    type="button"
                    className="w-full text-xs font-medium text-[var(--vc-muted)] hover:text-[var(--vc-text)] transition"
                    disabled={fpBusy}
                    onClick={() => setFpStep('request')}
                  >
                    Back
                  </button>
                </div>
              )}

              <div className="pt-2 text-center">
                <button
                  type="button"
                  className="text-xs font-medium text-[var(--vc-muted)] hover:text-[var(--vc-text)] transition"
                  onClick={() => { setFpOpen(false); props.setMode('login'); }}
                >
                  Back to Sign In
                </button>
                <div className="mt-2">
                  <button
                    type="button"
                    className="text-xs font-medium text-[var(--vc-muted)] hover:text-[var(--vc-text)] transition"
                    onClick={() => { setFpOpen(false); props.setMode('register'); }}
                  >
                    Create Account
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <main className="vc-entry flex min-h-svh items-center justify-center px-4 py-12 sm:px-8">
      <div className="grid w-full max-w-4xl overflow-hidden rounded-3xl border border-[var(--vc-border)] bg-[var(--vc-panel)] shadow-xl shadow-black/10 md:grid-cols-[0.92fr_1fr]">
        <div className="relative isolate flex flex-col justify-between overflow-hidden bg-slate-900 px-6 py-6 text-white md:min-h-[32rem] md:p-9">
          <div className="flex items-center gap-3 text-xl font-semibold tracking-tight">
            <span className="grid size-10 place-items-center rounded-xl bg-teal-300 text-slate-950"><IconShield /></span>
            VaultCode
          </div>
          <div aria-hidden="true" className="vc-dial hidden md:grid"><IconLock /></div>
          <p className="mt-4 max-w-64 text-lg font-medium leading-tight tracking-tight text-teal-50 md:text-3xl">End-to-end encrypted password manager</p>
        </div>
        <section className="p-6 sm:p-9">
          <div className="mb-7 flex items-center justify-between gap-2">
            <h1 className="text-2xl font-semibold tracking-tight">{props.mode === 'login' ? 'Sign in' : 'Create account'}</h1>
            <button type="button" onClick={toggleTheme} aria-label="Toggle theme" title="Toggle theme" className="grid size-10 place-items-center rounded-full border border-[var(--vc-border)] text-[var(--vc-muted)] hover:bg-[var(--vc-panel-2)]">
              {theme === 'dark' ? <IconSun /> : <IconMoon />}
            </button>
          </div>
          <div className="mb-5 flex rounded-xl bg-[var(--vc-panel-2)] p-1">
            {(['login', 'register'] as const).map((m) => (
              <button
                key={m}
                onClick={() => props.setMode(m)}
                className={`flex-1 rounded-lg py-2 text-sm font-medium transition-all ${
                  props.mode === m
                    ? 'bg-teal-700 text-white shadow'
                    : 'text-[var(--vc-muted)] hover:text-[var(--vc-text)]'
                }`}
              >
                {m === 'login' ? 'Sign In' : 'Create Account'}
              </button>
            ))}
          </div>

          {props.error && (
            <div className="mb-4 flex items-center gap-2 rounded-xl bg-red-500/10 border border-red-500/20 px-4 py-3 text-sm text-red-400">
              <span className="text-red-400">!</span>
              {props.error}
            </div>
          )}

          <div className="space-y-4">
            <div>
              <label className="text-sm font-medium text-[var(--vc-muted)]">Email</label>
              <input
                className="mt-1.5 w-full rounded-xl bg-[var(--vc-panel-2)] border border-[var(--vc-border)] px-3 py-2.5 text-sm text-[var(--vc-text)] placeholder:text-[var(--vc-muted-2)] outline-none focus:border-teal-500 focus:ring-1 focus:ring-teal-500/30 transition"
                value={props.email}
                onChange={(e) => props.setEmail(e.target.value)}
                placeholder="you@example.com"
                type="email"
                onKeyDown={(e) => e.key === 'Enter' && props.onSubmit()}
              />
            </div>
            <div>
              <label className="text-sm font-medium text-[var(--vc-muted)]">Password</label>
              <div className="relative mt-1.5">
                <input
                  className="w-full rounded-xl bg-[var(--vc-panel-2)] border border-[var(--vc-border)] px-3 py-2.5 pr-10 text-sm text-[var(--vc-text)] placeholder:text-[var(--vc-muted-2)] outline-none focus:border-teal-500 focus:ring-1 focus:ring-teal-500/30 transition"
                  value={props.password}
                  onChange={(e) => props.setPassword(e.target.value)}
                  placeholder="••••••••"
                  type={showPw ? 'text' : 'password'}
                  onKeyDown={(e) => e.key === 'Enter' && props.onSubmit()}
                />
                <button
                  type="button"
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-[var(--vc-muted)] hover:text-[var(--vc-text)]"
                  onClick={() => setShowPw(!showPw)}
                >
                  <IconEye off={showPw} />
                </button>
              </div>
            </div>
            <button
              className="w-full rounded-xl bg-teal-700 px-4 py-2.5 text-sm font-semibold text-white shadow hover:bg-teal-800 disabled:cursor-not-allowed disabled:opacity-50 transition"
              disabled={props.busy}
              onClick={props.onSubmit}
            >
              {props.busy ? 'Please wait…' : props.mode === 'login' ? 'Sign In' : 'Create Account'}
            </button>

            {props.mode === 'login' && (
              <button
                type="button"
                className="w-full text-xs font-medium text-[var(--vc-muted)] hover:text-[var(--vc-text)] transition"
                onClick={() => {
                  setFpOpen(true);
                  setFpStep('request');
                  setFpEmail(props.email || '');
                  setFpCode('');
                  setFpNewPw('');
                  setFpError(null);
                }}
              >
                Forgot password?
              </button>
            )}
          </div>
        </section>
      </div>
    </main>
  );
}

// ── Unlock Screen ──────────────────────────────────────────────────────────

function UnlockScreen(props: {
  hasVault: boolean;
  loading: boolean;
  fetchError: boolean;
  onRetry: () => void;
  password: string;
  setPassword: (v: string) => void;
  error: string | null;
  onUnlock: () => void;
  onCreate: () => void;
  onLogout: () => void;
}) {
  const [showPw, setShowPw] = useState(false);
  const strength = props.hasVault ? null : getStrength(props.password);
  const [theme, setThemeState] = useState<'light' | 'dark'>(() => (typeof document === 'undefined' ? 'dark' : getTheme()));

  function toggleTheme() {
    const next = theme === 'dark' ? 'light' : 'dark';
    setTheme(next);
    setThemeState(next);
  }

  return (
    <div className="vc-entry min-h-svh text-[var(--vc-text)] flex items-center justify-center p-4">
      <div className="fixed right-4 top-4 z-20">
        <button
          type="button"
          className="rounded-xl border border-[var(--vc-border)] bg-[var(--vc-panel)] p-2 text-[var(--vc-muted)] hover:text-[var(--vc-text)] transition"
          onClick={toggleTheme}
          title="Toggle theme"
          aria-label="Toggle theme"
        >
          {theme === 'dark' ? <IconSun /> : <IconMoon />}
        </button>
      </div>
      <div className="w-full max-w-md">
        <div className="mb-8 flex flex-col items-center">
          <div className="flex h-14 w-14 items-center justify-center rounded-2xl bg-teal-700 text-white shadow-lg shadow-indigo-500/30">
            <IconShield />
          </div>
          <h1 className="mt-4 text-2xl font-bold text-[var(--vc-text)]">VaultCode</h1>
          <p className="mt-1 text-sm text-[var(--vc-muted)]">
            {props.hasVault ? 'Enter your master password to unlock' : 'Create a master password for your vault'}
          </p>
        </div>

        <div className="rounded-2xl bg-[var(--vc-panel)] border border-[var(--vc-border)] p-6 shadow-2xl">
          <div className="mb-5 flex items-center gap-3 rounded-xl bg-[var(--vc-panel-2)] px-4 py-3">
            <div className="text-indigo-400"><IconLock /></div>
            <div>
              <div className="text-sm font-semibold text-[var(--vc-text)]">
                {props.fetchError ? 'Connection Error' : props.hasVault ? 'Vault Locked' : 'New Vault'}
              </div>
              <div className="text-xs text-[var(--vc-muted-2)]">
                {props.fetchError ? 'Unable to load your vault' : props.hasVault ? 'Encrypted on server' : 'Will be encrypted with your master password'}
              </div>
            </div>
          </div>

          {!props.hasVault && !props.loading && !props.fetchError && (
            <div className="mb-4 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3">
              <div className="flex items-start gap-2">
                <span className="mt-0.5 text-amber-400 text-base leading-none">⚠️</span>
                <div>
                  <div className="text-sm font-semibold text-amber-400">Important Warning</div>
                  <div className="mt-1 text-xs text-amber-300/80 leading-relaxed">
                    Your master password <span className="font-bold text-amber-300">cannot be recovered</span> if forgotten.
                    It is never sent to our servers — your vault can only be decrypted by you.
                    <br /><br />
                    <span className="font-semibold text-amber-300">Please write it down and keep it in a safe place.</span>
                    If you lose it, all your saved passwords will be permanently inaccessible.
                  </div>
                </div>
              </div>
            </div>
          )}

          {props.error && (
            <div className="mb-4 rounded-xl bg-red-500/10 border border-red-500/20 px-4 py-3 text-sm text-red-400">
              {props.error}
            </div>
          )}

          {props.loading ? (
            <div className="py-6 text-center text-sm text-[var(--vc-muted-2)]">Loading vault…</div>
          ) : props.fetchError ? (
            <div className="space-y-3">
              <div className="rounded-xl bg-red-500/10 border border-red-500/20 px-4 py-3 text-sm text-red-400">
                Could not reach the server. Check your connection and try again.
              </div>
              <button
                className="w-full rounded-xl bg-teal-700 px-4 py-2.5 text-sm font-semibold text-white shadow hover:bg-teal-800 transition"
                onClick={props.onRetry}
              >
                Try Again
              </button>
              <button
                className="w-full rounded-xl border border-[var(--vc-border)] bg-[var(--vc-panel-2)] px-4 py-2.5 text-sm font-medium text-[var(--vc-muted)] hover:text-[var(--vc-text)] transition"
                onClick={props.onLogout}
              >
                Sign Out
              </button>
            </div>
          ) : (
            <div className="space-y-4">
              <div>
                <label className="text-xs font-semibold uppercase tracking-wide text-[var(--vc-muted)]">
                  Master Password
                </label>
                <div className="relative mt-1.5">
                  <input
                    autoFocus
                    className="w-full rounded-xl bg-[var(--vc-panel-2)] border border-[var(--vc-border)] px-3 py-2.5 pr-10 text-sm text-[var(--vc-text)] placeholder:text-[var(--vc-muted-2)] outline-none focus:border-teal-500 focus:ring-1 focus:ring-teal-500/30 transition"
                    type={showPw ? 'text' : 'password'}
                    value={props.password}
                    onChange={(e) => props.setPassword(e.target.value)}
                    placeholder="Enter master password"
                    onKeyDown={(e) => e.key === 'Enter' && (props.hasVault ? props.onUnlock() : props.onCreate())}
                  />
                  <button
                    type="button"
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-[var(--vc-muted)] hover:text-[var(--vc-text)]"
                    onClick={() => setShowPw(!showPw)}
                  >
                    <IconEye off={showPw} />
                  </button>
                </div>
                {!props.hasVault && props.password && strength && (
                  <div className="mt-2">
                    <div className="flex gap-1">
                      {[1, 2, 3, 4, 5].map((i) => (
                        <div key={i} className={`h-1 flex-1 rounded-full transition-all ${i <= strength.score ? strength.color : 'bg-[var(--vc-border)]'}`} />
                      ))}
                    </div>
                    <div className="mt-1 text-xs text-[var(--vc-muted-2)]">{strength.label}</div>
                  </div>
                )}
              </div>
              <button
                className="w-full rounded-xl bg-teal-700 px-4 py-2.5 text-sm font-semibold text-white shadow hover:bg-teal-800 transition"
                onClick={props.hasVault ? props.onUnlock : props.onCreate}
              >
                {props.hasVault ? 'Unlock Vault' : 'Create Vault'}
              </button>
              <button
                className="w-full rounded-xl border border-[var(--vc-border)] bg-[var(--vc-panel-2)] px-4 py-2.5 text-sm font-medium text-[var(--vc-muted)] hover:text-[var(--vc-text)] transition"
                onClick={props.onLogout}
              >
                Sign Out
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// ── Vault Item Card ────────────────────────────────────────────────────────

function VaultCard(props: {
  item: VaultItem;
  onDelete: () => void;
  expanded: boolean;
  onToggle: () => void;
  onEdit: () => void;
  onQuickFill: (item: VaultItem) => void;
  health?: {
    isWeak: boolean;
    reusedCount: number;
  };
}) {
  const [revealed, setRevealed] = useState(false);
  const { copied, copy } = useCopy();
  const initials = (props.item.title || '?').slice(0, 2).toUpperCase();
  const color = avatarColor(props.item.title);
  const openUrl = props.item.url || (props.item.host ? `https://${props.item.host}` : null);
  const effectiveCategory = loginGroup(props.item);

  return (
    <div className="group rounded-xl bg-[var(--vc-panel)] border border-[var(--vc-border)] px-3 py-2.5 hover:border-[var(--vc-border-2)] transition">
      <div className="flex items-start gap-2.5">
        <div className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-xs font-bold text-white ${color}`}>
          {initials}
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <div className="truncate font-semibold text-[var(--vc-text)]">{props.item.title}</div>
              <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-1">
                {props.item.username && (
                  <div className="text-xs text-[var(--vc-muted)] truncate">{props.item.username}</div>
                )}
                {props.item.host && (
                  <div className="text-[11px] text-[var(--vc-muted)] truncate">{props.item.host}</div>
                )}
                {effectiveCategory && (
                  <div className="text-[11px] rounded-full bg-[var(--vc-panel-2)] px-2 py-0.5 text-[var(--vc-muted)]">
                    {effectiveCategory}
                  </div>
                )}
                {props.health?.isWeak && (
                  <div className="text-[11px] rounded-full bg-red-500/10 px-2 py-0.5 text-red-500">
                    Weak
                  </div>
                )}
                {!!props.health?.reusedCount && props.health.reusedCount > 1 && (
                  <div className="text-[11px] rounded-full bg-amber-500/10 px-2 py-0.5 text-amber-500">
                    Similar x{props.health.reusedCount}
                  </div>
                )}
              </div>
            </div>
            <div className="shrink-0 flex items-center gap-1">
              {openUrl && (
                <>
                  <button
                    onClick={() => {
                      window.open(openUrl, '_blank', 'noopener,noreferrer');
                    }}
                    className="rounded-lg p-1 text-[var(--vc-muted)] hover:text-[var(--vc-text)] hover:bg-[var(--vc-panel-2)] transition"
                    title="Open site"
                    type="button"
                  >
                    <IconExternalLink />
                  </button>
                  {props.item.password && (
                    <button
                      onClick={() => {
                        copy(props.item.password!, `${props.item.id}-pw`);
                        window.open(openUrl, '_blank', 'noopener,noreferrer');
                        props.onQuickFill(props.item);
                      }}
                      className="rounded-lg p-1 text-indigo-500 hover:text-indigo-600 hover:bg-indigo-500/10 transition"
                      title="Open site — password copied to clipboard"
                      type="button"
                    >
                      <IconZap />
                    </button>
                  )}
                </>
              )}
              <button
                onClick={props.onEdit}
                className="rounded-lg p-1 text-[var(--vc-muted)] hover:text-[var(--vc-text)] hover:bg-[var(--vc-panel-2)] transition"
                title="Edit"
                type="button"
              >
                <IconPencil />
              </button>
              <button
                onClick={() => {
                  props.onToggle();
                }}
                className="rounded-lg p-1 text-[var(--vc-muted)] hover:text-[var(--vc-text)] hover:bg-[var(--vc-panel-2)] transition"
                title={props.expanded ? 'Collapse' : 'Expand'}
                type="button"
              >
                <IconChevronDown className={props.expanded ? 'rotate-180 transition-transform' : 'transition-transform'} />
              </button>
              <button
                onClick={props.onDelete}
                className="rounded-lg p-1 text-[var(--vc-muted-2)] opacity-0 group-hover:opacity-100 hover:bg-red-500/10 hover:text-red-500 transition"
                title="Delete"
                type="button"
              >
                <IconTrash />
              </button>
            </div>
          </div>

          {props.expanded && (
            <div className="mt-2 space-y-1.5">
            {props.item.username && (
              <div className="flex items-center justify-between rounded-lg bg-[var(--vc-panel-2)] px-2.5 py-1.5">
                <div className="min-w-0">
                  <div className="text-[11px] text-[var(--vc-muted)]">Username</div>
                  <div className="text-xs text-[var(--vc-text)] truncate">{props.item.username}</div>
                </div>
                <button
                  onClick={() => copy(props.item.username!, `${props.item.id}-user`)}
                  className={`ml-2 shrink-0 rounded-lg p-1 transition ${copied === `${props.item.id}-user` ? 'text-emerald-500' : 'text-[var(--vc-muted)] hover:text-[var(--vc-text)] hover:bg-[var(--vc-panel)]'}`}
                  type="button"
                >
                  <IconCopy done={copied === `${props.item.id}-user`} />
                </button>
              </div>
            )}

            {props.item.password && (
              <div className="flex items-center justify-between rounded-lg bg-[var(--vc-panel-2)] px-2.5 py-1.5">
                <div className="min-w-0 flex-1">
                  <div className="text-[11px] text-[var(--vc-muted)]">Password</div>
                  <div className="font-mono text-xs text-[var(--vc-text)] truncate">
                    {revealed ? props.item.password : '••••••••••••'}
                  </div>
                  <div className="mt-0.5 text-[11px] text-[var(--vc-muted-2)]">
                    Updated {formatDateShort(props.item.updatedAt)}
                  </div>
                </div>
                <div className="ml-2 flex shrink-0 items-center gap-1">
                  <button
                    onClick={() => setRevealed(!revealed)}
                    className="rounded-lg p-1 text-[var(--vc-muted)] hover:text-[var(--vc-text)] hover:bg-[var(--vc-panel)] transition"
                    type="button"
                  >
                    <IconEye off={revealed} />
                  </button>
                  <button
                    onClick={() => copy(props.item.password!, `${props.item.id}-pw`)}
                    className={`rounded-lg p-1 transition ${copied === `${props.item.id}-pw` ? 'text-emerald-500' : 'text-[var(--vc-muted)] hover:text-[var(--vc-text)] hover:bg-[var(--vc-panel)]'}`}
                    type="button"
                  >
                    <IconCopy done={copied === `${props.item.id}-pw`} />
                  </button>
                </div>
              </div>
            )}

            {openUrl && (
              <div className="flex items-center gap-2 rounded-lg bg-[var(--vc-panel-2)] px-2.5 py-1.5">
                <a
                  href={openUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="flex-1 text-[11px] text-indigo-500 hover:text-indigo-600 transition truncate"
                >
                  <span className="truncate">{props.item.url || openUrl}</span>
                </a>
                {props.item.password && (
                  <button
                    onClick={() => {
                      copy(props.item.password!, `${props.item.id}-pw`);
                      window.open(openUrl, '_blank', 'noopener,noreferrer');
                      props.onQuickFill(props.item);
                    }}
                    className="shrink-0 text-[11px] font-medium text-indigo-500 hover:text-indigo-600 hover:bg-indigo-500/10 px-2 py-1 rounded transition"
                    title="Open site — password copied to clipboard"
                    type="button"
                  >
                    Open & Fill
                  </button>
                )}
              </div>
            )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// ── Add Login Form ─────────────────────────────────────────────────────────

function AddLoginForm(props: {
  onSave: (form: { id?: string; title: string; host: string; username: string; password: string; url: string; category: string }) => void;
  prefill?: Partial<{ title: string; host: string; username: string; password: string; url: string; category: string }> | null;
  editingId?: string | null;
  onCancel?: () => void;
}) {
  const [title, setTitle] = useState('');
  const [host, setHost] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [url, setUrl] = useState('');
  const [category, setCategory] = useState(props.prefill?.category ?? '');
  const [showPw, setShowPw] = useState(false);
  const strength = password ? getStrength(password) : null;

  useEffect(() => {
    if (!props.prefill) return;
    if (typeof props.prefill.title === 'string') setTitle(props.prefill.title);
    if (typeof props.prefill.host === 'string') setHost(props.prefill.host);
    if (typeof props.prefill.username === 'string') setUsername(props.prefill.username);
    if (typeof props.prefill.password === 'string') { setPassword(props.prefill.password); setShowPw(false); }
    if (typeof props.prefill.url === 'string') setUrl(props.prefill.url);
    if (typeof props.prefill.category === 'string') setCategory(props.prefill.category);
  }, [props.prefill]);

  const suggestedGroup = autoCategoryFor({ title, url, host });

  function handleSave() {
    if (!title.trim()) return;
    props.onSave({ id: props.editingId ?? undefined, title, host, username, password, url, category: category.trim() || suggestedGroup });
    setTitle(''); setHost(''); setUsername(''); setPassword(''); setUrl(''); setCategory('');
  }

  return (
    <div className="rounded-2xl bg-[var(--vc-panel)] border border-[var(--vc-border)] p-5">
      <div className="mb-4 flex items-center justify-between gap-2">
        <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-indigo-500/20 text-indigo-400">
          <IconPlus />
        </div>
        <div className="min-w-0 flex-1">
          <h2 className="font-semibold text-[var(--vc-text)] truncate">{props.editingId ? 'Edit Login' : 'Add New Login'}</h2>
          <div className="text-xs text-[var(--vc-muted)] truncate">{props.editingId ? 'Update your saved credential' : 'Save a new credential into your vault'}</div>
        </div>
        {props.onCancel && (
          <button
            type="button"
            onClick={props.onCancel}
            className="shrink-0 rounded-xl border border-[var(--vc-border)] bg-[var(--vc-panel-2)] px-3 py-2 text-xs font-medium text-[var(--vc-muted)] hover:text-[var(--vc-text)] transition"
          >
            Close
          </button>
        )}
      </div>
      <div className="space-y-3">
        <FormField label="Title" value={title} onChange={setTitle} placeholder="e.g. Gmail" />
        <label className="block text-sm font-medium">Group
          <input list="vault-groups" value={category} onChange={e => setCategory(e.target.value)}
            placeholder={'Auto · ' + suggestedGroup}
            className="mt-1.5 w-full rounded-xl border border-[var(--vc-border)] bg-[var(--vc-panel-2)] px-3 py-2.5" />
          <span className="mt-1 block text-xs text-[var(--vc-muted)]">Choose a group or type a new name.</span>
        </label>
        <FormField label="Username / Email" value={username} onChange={setUsername} placeholder="e.g. admin" />
        <div>
          <label className="text-xs font-semibold uppercase tracking-wide text-[var(--vc-muted)]">Password</label>
          <div className="relative mt-1.5">
            <input
              className="w-full rounded-xl bg-[var(--vc-panel-2)] border border-[var(--vc-border)] px-3 py-2.5 pr-16 text-sm text-[var(--vc-text)] placeholder:text-[var(--vc-muted-2)] outline-none focus:border-teal-500 focus:ring-1 focus:ring-teal-500/30 transition font-mono"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••"
              type={showPw ? 'text' : 'password'}
            />
            <div className="absolute right-2 top-1/2 -translate-y-1/2 flex items-center gap-0.5">
              <button
                type="button"
                title="Generate password"
                onClick={() => { setPassword(generatePassword()); setShowPw(true); }}
                className="rounded-lg p-1.5 text-[var(--vc-muted)] hover:text-indigo-500 transition"
              >
                <IconWand />
              </button>
              <button
                type="button"
                onClick={() => setShowPw(!showPw)}
                className="rounded-lg p-1.5 text-[var(--vc-muted)] hover:text-[var(--vc-text)] transition"
              >
                <IconEye off={showPw} />
              </button>
            </div>
          </div>
          {strength && password && (
            <div className="mt-2">
              <div className="flex gap-1">
                {[1, 2, 3, 4, 5].map((i) => (
                  <div key={i} className={`h-1 flex-1 rounded-full transition-all ${i <= strength.score ? strength.color : 'bg-[var(--vc-border)]'}`} />
                ))}
              </div>
              <div className="mt-1 text-xs text-[var(--vc-muted-2)]">{strength.label}</div>
            </div>
          )}
        </div>
        <FormField label="Host / IP" value={host} onChange={setHost} placeholder="e.g. 192.168.1.1" />
        <FormField label="Login URL" value={url} onChange={setUrl} placeholder="https://example.com/login" />
        <button
          className="w-full rounded-xl bg-teal-700 px-4 py-2.5 text-sm font-semibold text-white hover:bg-teal-800 disabled:opacity-40 disabled:cursor-not-allowed transition"
          disabled={!title.trim()}
          onClick={handleSave}
        >
          {props.editingId ? 'Update Login' : 'Save Login'}
        </button>
      </div>
    </div>
  );
}

function FormField({ label, value, onChange, placeholder }: {
  label: string; value: string; onChange: (v: string) => void; placeholder?: string;
}) {
  return (
    <div>
      <label className="text-xs font-semibold uppercase tracking-wide text-[var(--vc-muted)]">{label}</label>
      <input
        className="mt-1.5 w-full rounded-xl bg-[var(--vc-panel-2)] border border-[var(--vc-border)] px-3 py-2.5 text-sm text-[var(--vc-text)] placeholder:text-[var(--vc-muted-2)] outline-none focus:border-teal-500 focus:ring-1 focus:ring-teal-500/30 transition"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        type="text"
      />
    </div>
  );
}

function VaultScreen(props: {
  vault: VaultBlobV1;
  onUpsert: (form: { id?: string; title: string; host: string; username: string; password: string; url: string; category: string }) => void;
  onDelete: (id: string) => void;
  onClearAll: () => Promise<void>;
  onAddGroup: (name: string) => Promise<void>;
  onMove: (ids: Set<string>, group?: string) => Promise<void>;
  onImportRows: (items: VaultItem[]) => Promise<void>;
  lockMinutes: number;
  changeLockMinutes: (minutes: number) => void;
  onLock: () => void;
  onLogout: () => void;
}) {
  const exportDialog = useRef<HTMLDialogElement>(null);
  const exportKind = useRef<'logins' | 'backup'>('logins');
  const [exportError, setExportError] = useState('');
  const [exportBusy, setExportBusy] = useState(false);
  function openExport(kind: 'logins' | 'backup') {
    exportKind.current = kind;
    setExportError('');
    exportDialog.current?.showModal();
  }

  const [search, setSearch] = useState('');
  const [importError, setImportError] = useState<string | null>(null);
  const [importOk, setImportOk] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [prefill, setPrefill] = useState<Partial<{ title: string; host: string; username: string; password: string; url: string; category: string }> | null>(null);
  const [theme, setThemeState] = useState<'light' | 'dark'>(() => (typeof document === 'undefined' ? 'dark' : getTheme()));
  const [fillToast, setFillToast] = useState<{ title: string; username?: string } | null>(null);
  const [csvMapOpen, setCsvMapOpen] = useState(false);
  const [csvHeaders, setCsvHeaders] = useState<string[]>([]);
  const [csvAllRows, setCsvAllRows] = useState<Record<string, string>[]>([]);
  const [fieldMap, setFieldMap] = useState<FieldMap>({ title: '', username: '', password: '', url: '', host: '', category: '' });
  const [csvImporting, setCsvImporting] = useState(false);
  const [lastImportCount, setLastImportCount] = useState(0);
  const clearDialog = useRef<HTMLDialogElement>(null);
  const [clearError, setClearError] = useState('');
  const [clearBusy, setClearBusy] = useState(false);
  const [backupChecked, setBackupChecked] = useState(false);

  function openClearConfirm() {
    setBackupChecked(false);
    setClearError('');
    clearDialog.current?.showModal();
  }

  function closeClearConfirm() {
    if (clearBusy) return;
    setBackupChecked(false);
    clearDialog.current?.close();
  }

  function handleQuickFill(item: VaultItem) {
    setFillToast({ title: item.title ?? item.host ?? 'site', username: item.username });
    setTimeout(() => setFillToast(null), 4000);
  }

  const reuseMap = useMemo(() => {
    const map = new Map<string, number>();
    for (const it of props.vault.items) {
      const pw = it.password;
      if (!pw) continue;
      map.set(pw, (map.get(pw) ?? 0) + 1);
    }
    return map;
  }, [props.vault.items]);

  function toggleTheme() {
    const next = theme === 'dark' ? 'light' : 'dark';
    setTheme(next);
    setThemeState(next);
  }

  const preview = useRef<HTMLDialogElement>(null);
  const suggestions = useMemo(() => {
    const counts = new Map<string, number>();
    const ids = new Set<string>();
    for (const item of props.vault.items) {
      const name = loginGroup(item);
      if (name === 'General' || name === item.category?.trim()) continue;
      ids.add(item.id);
      counts.set(name, (counts.get(name) ?? 0) + 1);
    }
    return { counts, ids };
  }, [props.vault.items]);
  const groupDialog = useRef<HTMLDialogElement>(null);
  const [groupError, setGroupError] = useState('');
  const [updatingGroup, setUpdatingGroup] = useState(false);
  const [group, setGroup] = useState('');
  const [selected, setSelected] = useState(new Set<string>());
  const [destination, setDestination] = useState('');
  const [moving, setMoving] = useState(false);
  const [moveError, setMoveError] = useState('');
  const groups = useMemo(() => {
    const counts = new Map<string, number>();
    for (const name of props.vault.groups ?? []) counts.set(name, 0);
    for (const item of props.vault.items) {
      const name = loginGroup(item);
      counts.set(name, (counts.get(name) ?? 0) + 1);
    }
    return [...counts].sort(([a], [b]) => a.localeCompare(b));
  }, [props.vault.items, props.vault.groups]);
  const activeGroup = groups.some(([name]) => name === group) ? group : '';
  const filtered = useMemo(() => {
    const q = search.toLowerCase().trim();
    return props.vault.items.filter(item => {
      const name = loginGroup(item);
      if (activeGroup && activeGroup !== name) return false;
      return !q || [item.title, item.username, item.url, item.host, name]
        .some(value => value?.toLowerCase().includes(q));
    });
  }, [props.vault.items, search, activeGroup]);

  function clearSelection() {
    setSelected(new Set());
    setDestination('');
    setMoveError('');
  }

  async function moveSelected() {
    const name = destination.trim();
    if (!name || !selected.size || moving) return;
    setMoving(true);
    try {
      await props.onMove(selected, name);
      setUpdatingGroup(false);
      clearSelection();
      setSearch('');
      setGroup(name);
    } catch {
      setMoveError('Move failed. Check your connection and try again.');
    } finally {
      setMoving(false);
    }
  }

  return (
    <div aria-busy={moving} className="min-h-screen bg-[var(--vc-bg)] text-[var(--vc-text)]">
      {moving && <div className="fixed inset-0 z-50 cursor-wait bg-black/10" />}
      <dialog ref={exportDialog} aria-labelledby="export-title"
        onClose={e => e.currentTarget.querySelector('form')?.reset()}
        className="fixed inset-0 m-auto w-[min(24rem,90vw)] rounded-2xl border border-[var(--vc-border)] bg-[var(--vc-panel)] p-6 text-[var(--vc-text)] backdrop:bg-black/65">
        <form onSubmit={async e => {
          e.preventDefault();
          if (exportBusy) return;
          const form = e.currentTarget;
          const password = String(new FormData(form).get('password') || '');
          const name = 'vaultcode-' + exportKind.current + '-' + new Date().toISOString().slice(0, 10);
          setExportBusy(true);
          try {
            await downloadZipCsv(name + '.zip', name + '.csv', buildLoginsCsv(props.vault.items, exportKind.current === 'backup'), password);
            exportDialog.current?.close();
          } catch {
            setExportError('Download failed. Please try again.');
          } finally {
            setExportBusy(false);
          }
        }}>
          <h2 id="export-title" className="text-xl font-semibold">Export encrypted ZIP</h2>
          <label className="mt-4 block text-sm">Backup password (12 characters minimum)
            <input name="password" type="password" autoComplete="new-password" required minLength={12}
              className="mt-2 w-full rounded-lg border border-[var(--vc-border)] bg-[var(--vc-panel-2)] p-2" />
          </label>
          {exportError && <p role="alert" className="mt-2 text-sm">{exportError}</p>}
          <div className="mt-5 flex justify-end gap-4">
            <button type="button" onClick={() => exportDialog.current?.close()}>Cancel</button>
            <button disabled={exportBusy} className="rounded-lg bg-teal-700 px-3 py-2 text-white">Download ZIP</button>
          </div>
        </form>
      </dialog>
      <header className="sticky top-0 z-10 border-b border-[var(--vc-border-2)] bg-[var(--vc-bg)]/95 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-3 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-2 mr-2">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-teal-700 text-white">
              <IconShield />
            </div>
            <span className="font-bold text-[var(--vc-text)] hidden sm:block">VaultCode</span>
          </div>

          <div className="relative min-w-36 flex-1 lg:max-w-sm">
            <div className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-500">
              <IconSearch />
            </div>
            <input
              className="w-full rounded-xl bg-[var(--vc-panel)] border border-[var(--vc-border)] pl-9 pr-3 py-2 text-sm text-[var(--vc-text)] placeholder:text-[var(--vc-muted-2)] outline-none focus:border-teal-500 focus:ring-1 focus:ring-teal-500/30 transition"
              value={search}
              onChange={(e) => { clearSelection(); setSearch(e.target.value); }}
              placeholder="Search logins or groups…"
            />
          </div>

          <div className="flex w-full flex-wrap items-center gap-2 lg:ml-auto lg:w-auto">
            <button
              type="button"
              className="rounded-xl border border-[var(--vc-border)] bg-[var(--vc-panel)] p-2 text-[var(--vc-muted)] hover:text-[var(--vc-text)] transition"
              onClick={toggleTheme}
              title="Toggle theme"
              aria-label="Toggle theme"
            >
              {theme === 'dark' ? <IconSun /> : <IconMoon />}
            </button>
            <button
              type="button"
              className="rounded-xl border border-[var(--vc-border)] bg-[var(--vc-panel)] p-2 text-[var(--vc-muted)] hover:text-[var(--vc-text)] transition"
              onClick={() => openExport('logins')}
              title="Export ZIP (Password)"
              aria-label="Export ZIP (Password)"
            >
              <IconDownload />
            </button>
            <label
              className="cursor-pointer rounded-xl border border-[var(--vc-border)] bg-[var(--vc-panel)] p-2 text-[var(--vc-muted)] hover:text-[var(--vc-text)] transition"
              title="Import CSV"
              aria-label="Import CSV"
            >
              <IconUpload />
              <input
                type="file" accept="text/csv,.csv" className="hidden"
                onChange={async (e) => {
                  const f = e.target.files?.[0];
                  if (!f) return;
                  e.target.value = '';
                  setImportError(null); setImportOk(false);
                  try {
                    const text = await f.text();
                    const rows = parseCsv(text);
                    if (rows.length === 0) { setImportError('CSV is empty or has no data rows.'); return; }
                    const headers = Object.keys(rows[0]!);
                    setCsvHeaders(headers);
                    setCsvAllRows(rows);
                    setFieldMap(autoDetectFieldMap(headers));
                    setCsvMapOpen(true);
                  } catch {
                    setImportError('Could not read CSV file.');
                  }
                }}
              />
            </label>
            {props.vault.items.length > 0 && (
              <button
                type="button"
                onClick={openClearConfirm}
                className="inline-flex items-center gap-1.5 rounded-xl border border-red-500/30 bg-[var(--vc-panel)] px-3 py-2 text-xs font-medium text-red-500 hover:bg-red-500/10 transition"
                title="Clear all logins"
                aria-label="Clear all logins"
              >
                <IconTrash /> Clear All
              </button>
            )}
            <label className="flex items-center gap-2 text-sm">
              Auto-lock
              <select className="rounded-lg border border-[var(--vc-border)] bg-[var(--vc-panel)] px-1 py-2 text-xs" aria-label="Auto-lock after inactivity" value={props.lockMinutes} onChange={(e) => props.changeLockMinutes(Number(e.target.value))}>
                {[1, 5, 15].map((m) => <option key={m} value={m}>{m} min</option>)}
              </select>
            </label>
            <button
              onClick={props.onLock}
              className="rounded-xl border border-[var(--vc-border)] bg-[var(--vc-panel)] px-3 py-2 text-xs font-medium text-[var(--vc-muted)] hover:text-[var(--vc-text)] transition"
              title="Lock"
              aria-label="Lock"
            >
              <IconLock />
            </button>
            <button
              onClick={props.onLogout}
              className="rounded-xl border border-[var(--vc-border)] bg-[var(--vc-panel)] p-2 text-[var(--vc-muted)] hover:text-[var(--vc-text)] transition"
              title="Sign Out"
              aria-label="Sign Out"
            >
              <IconLogOut />
            </button>
          </div>
        </div>
      </header>

      {(importError || importOk) && (
        <div className={`mx-auto max-w-6xl px-4 pt-3`}>
          <div className={`rounded-xl px-4 py-3 text-sm ${importError ? 'bg-red-500/10 border border-red-500/20 text-red-400' : 'bg-emerald-500/10 border border-emerald-500/20 text-emerald-400'}`}>
            {importError ?? `✓ Imported ${lastImportCount} login${lastImportCount !== 1 ? 's' : ''} — ${props.vault.items.length} total in vault`}
          </div>
        </div>
      )}

      <main className={`mx-auto max-w-6xl px-4 py-8 sm:px-6 ${editorOpen ? 'lg:pr-[420px]' : ''}`}>
        <datalist id="vault-groups">
          {Array.from(new Set(['Google', 'Clients', 'Personal', 'Work', 'Banking', 'Hosting', ...groups.map(([name]) => name)]))
            .map(name => <option key={name} value={name} />)}
        </datalist>
        {suggestions.ids.size > 0 && (
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--vc-border)] bg-[var(--vc-panel)] px-4 py-3 text-sm">
            <span>Auto-grouped {suggestions.ids.size} existing {suggestions.ids.size === 1 ? 'login' : 'logins'} by site and title.</span>
            <button className="flex items-center gap-2 font-semibold text-teal-600" onClick={() => {
              setMoveError('');
              preview.current?.showModal();
            }}><IconWand /> Review groups</button>
          </div>
        )}
        <dialog ref={preview} aria-labelledby="auto-title" onCancel={e => { if (moving) e.preventDefault(); }}
          className="fixed inset-0 m-auto max-h-[85svh] w-[min(26rem,92vw)] overflow-auto rounded-2xl bg-[var(--vc-panel)] p-6 text-[var(--vc-text)] backdrop:bg-black/60">
          <h2 id="auto-title" className="text-xl font-semibold">Save automatic groups?</h2>
          <p className="my-3 text-sm text-[var(--vc-muted)]">Only unassigned and General logins are included. Your custom groups stay as they are.</p>
          {[...suggestions.counts].map(([name, count]) => (
            <div key={name} className="flex justify-between border-b border-[var(--vc-border)] py-2"><span>{name}</span><span>{count}</span></div>
          ))}
          {moveError && <p role="alert">{moveError}</p>}
          <div className="mt-5 flex justify-end gap-4">
            <button disabled={moving} onClick={() => preview.current?.close()}>Cancel</button>
            <button disabled={moving} className="rounded-xl bg-teal-700 px-4 py-2 text-white" onClick={async () => {
              setMoving(true);
              try {
                await props.onMove(suggestions.ids);
                clearSelection();
                preview.current?.close();
              } catch {
                setMoveError('Could not save groups. Please try again.');
              } finally {
                setMoving(false);
              }
            }}>Save groups</button>
          </div>
        </dialog>
        <dialog ref={groupDialog} aria-labelledby="new-group-title" onCancel={e => { if (moving) e.preventDefault(); }}
          className="fixed inset-0 m-auto w-[min(24rem,92vw)] rounded-2xl bg-[var(--vc-panel)] p-6 text-[var(--vc-text)] shadow-xl backdrop:bg-black/60">
          <form onSubmit={async e => {
            e.preventDefault();
            if (moving) return;
            const name = String(new FormData(e.currentTarget).get('group') ?? '').trim();
            if (!name) return setGroupError('Enter a group name.');
            if (['All logins', ...groups.map(([key]) => key)].some(key => key.toLowerCase() === name.toLowerCase())) {
              setGroupError('This group already exists.');
              return;
            }
            setMoving(true);
            try {
              await props.onAddGroup(name);
              clearSelection();
              setUpdatingGroup(false);
              setSearch('');
              setGroup(name);
              groupDialog.current?.close();
            } catch {
              setGroupError('Could not save the group. Please try again.');
            } finally {
              setMoving(false);
            }
          }}>
            <h2 id="new-group-title" className="mb-4 text-xl font-semibold">Add Group</h2>
            <label className="text-sm">Group name
              <input name="group" required autoComplete="off" placeholder="e.g. Client A" onChange={() => setGroupError('')}
                className="mt-2 w-full rounded-lg border border-[var(--vc-border)] bg-[var(--vc-panel-2)] px-3 py-2" />
            </label>
            {groupError && <p role="alert" className="mt-2 text-sm text-red-500">{groupError}</p>}
            <div className="mt-5 flex justify-end gap-4">
              <button type="button" disabled={moving} onClick={() => groupDialog.current?.close()}>Cancel</button>
              <button disabled={moving} className="rounded-lg bg-teal-700 px-4 py-2 text-white">{moving ? 'Saving…' : 'Create group'}</button>
            </div>
          </form>
        </dialog>
        <nav aria-label="Login groups" className="mb-6 flex max-h-40 flex-wrap gap-2 overflow-y-auto">
          {([['', props.vault.items.length], ...groups] as [string, number][]).map(([name, count]) => (
            <button key={name} aria-pressed={activeGroup === name}
              onClick={() => { clearSelection(); setGroup(name); setSearch(''); }}
              className="flex max-w-full items-center gap-2 rounded-full border border-[var(--vc-border)] bg-[var(--vc-panel)] px-4 py-2 text-sm font-medium aria-pressed:border-teal-700 aria-pressed:bg-teal-700 aria-pressed:text-white">
              <IconFolder />
              <span className="truncate">{name || 'All logins'}</span>
              <span className="text-xs tabular-nums opacity-80">{count}</span>
            </button>
          ))}
        </nav>
        <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-xl font-semibold tracking-tight sm:text-2xl">
            Saved Logins
            <span className="ml-2 rounded-full bg-[var(--vc-panel-2)] px-2 py-0.5 text-xs text-[var(--vc-muted)]">
              {filtered.length}
            </span>
          </h2>

          <div className="flex flex-wrap items-center gap-2">
            <button className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--vc-border)] bg-[var(--vc-panel)] px-3 py-2 text-xs font-semibold"
              onClick={() => {
                setGroupError('');
                groupDialog.current?.querySelector('form')?.reset();
                groupDialog.current?.showModal();
              }}>
              <IconFolder /> Add Group
            </button>
            {props.vault.items.length > 0 && (
              <button aria-pressed={updatingGroup} className="inline-flex items-center gap-1.5 rounded-xl border border-[var(--vc-border)] bg-[var(--vc-panel)] px-3 py-2 text-xs font-semibold aria-pressed:border-teal-600"
                onClick={() => {
                  clearSelection();
                  if (!updatingGroup && !filtered.length) { setGroup(''); setSearch(''); }
                  setUpdatingGroup(!updatingGroup);
                }}>
                <IconPencil /> {updatingGroup ? 'Cancel' : 'Update Group'}
              </button>
            )}
            {search && (
              <button onClick={() => { clearSelection(); setSearch(''); }} className="text-xs text-[var(--vc-muted)] hover:text-[var(--vc-text)] transition">
                Clear search
              </button>
            )}
            <button
              type="button"
              onClick={() => { clearSelection(); setUpdatingGroup(false); setEditorOpen(true); setEditingId(null); setPrefill({ category: activeGroup }); }}
              className="inline-flex items-center gap-1.5 rounded-xl bg-teal-700 px-3 py-2 text-xs font-semibold text-white hover:bg-teal-800 transition"
            >
              <IconPlus /> Add Login
            </button>
          </div>
        </div>

        {updatingGroup && filtered.length > 0 && (
          <div className="mb-4 flex flex-wrap items-center gap-3 text-sm">
            <label className="flex items-center gap-2">
              <input type="checkbox" className="size-4 accent-teal-700"
                checked={filtered.every(item => selected.has(item.id))}
                onChange={e => setSelected(new Set(e.target.checked ? filtered.map(item => item.id) : []))} />
              Select all
            </label>
            {selected.size > 0 && <>
              <span>{selected.size} selected</span>
              <input list="vault-groups" aria-label="Destination group" placeholder="Existing or new group"
                value={destination} onChange={e => setDestination(e.target.value)}
                className="min-w-0 rounded-lg border border-[var(--vc-border)] bg-[var(--vc-panel)] px-3 py-2" />
              <button className="rounded-lg bg-teal-700 px-4 py-2 font-medium text-white disabled:opacity-50"
                disabled={moving || !destination.trim()} onClick={moveSelected}>{moving ? 'Moving…' : 'Move to group'}</button>
              {moveError && <span role="alert">{moveError}</span>}
            </>}
          </div>
        )}
        {filtered.length === 0 ? (
          <div className="flex flex-col items-center justify-center rounded-2xl border border-[var(--vc-border)] bg-[var(--vc-panel)] py-20 shadow-sm text-center">
            <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-[var(--vc-panel)] text-[var(--vc-muted)] mb-3">
              <IconLock />
            </div>
            <div className="text-sm font-medium text-[var(--vc-muted)]">
              {search ? 'No logins match your search' : 'No logins saved yet'}
            </div>
            <div className="mt-1 text-xs text-[var(--vc-muted-2)]">
              {search ? 'Try a different search term' : 'Add your first login using the button above'}
            </div>
          </div>
        ) : (
          <div className="space-y-1.5">
            {filtered.map((item) => (
              <div key={item.id} className={updatingGroup ? 'grid grid-cols-[auto_minmax(0,1fr)] items-start gap-2' : ''}>
              {updatingGroup && <input type="checkbox" className="mt-5 size-4 accent-teal-700" aria-label={'Select ' + item.title}
                checked={selected.has(item.id)} onChange={e => {
                  const next = new Set(selected);
                  if (e.target.checked) next.add(item.id);
                  else next.delete(item.id);
                  setSelected(next);
                }} />}
              <VaultCard
                item={item}
                expanded={expandedId === item.id}
                onToggle={() => setExpandedId((cur) => (cur === item.id ? null : item.id))}
                onQuickFill={handleQuickFill}
                onEdit={() => {
                  setEditorOpen(true);
                  clearSelection();
                  setEditingId(item.id);
                  setPrefill({
                    title: item.title ?? '',
                    host: item.host ?? '',
                    username: item.username ?? '',
                    password: item.password ?? '',
                    url: item.url ?? '',
                    category: loginGroup(item),
                  });
                  if (expandedId !== item.id) setExpandedId(item.id);
                }}
                onDelete={() => { clearSelection(); props.onDelete(item.id); }}
                health={{
                  isWeak: Boolean(item.password && (getStrength(item.password).score <= 2)),
                  reusedCount: item.password ? (reuseMap.get(item.password) ?? 0) : 0,
                }}
              />
              </div>
            ))}
          </div>
        )}
      </main>

      {editorOpen && (
        <div className="fixed inset-0 z-20 lg:hidden">
          <button
            type="button"
            className="absolute inset-0 bg-black/40"
            onClick={() => { setEditorOpen(false); setEditingId(null); setPrefill(null); }}
            aria-label="Close editor"
          />
          <div className="absolute right-0 top-0 h-full w-[92%] max-w-md border-l border-[var(--vc-border)] bg-[var(--vc-bg)] p-4 overflow-y-auto">
            <AddLoginForm
              onSave={(form) => {
                props.onUpsert(form);
                setEditorOpen(false);
                setEditingId(null);
                setPrefill(null);
              }}
              prefill={prefill}
              editingId={editingId}
              onCancel={() => { setEditorOpen(false); setEditingId(null); setPrefill(null); }}
            />
          </div>
        </div>
      )}

      {editorOpen && (
        <div className="hidden lg:block fixed right-0 top-14 z-20 h-[calc(100vh-3.5rem)] w-[420px] border-l border-[var(--vc-border)] bg-[var(--vc-bg)] p-4 overflow-y-auto">
          <AddLoginForm
            onSave={(form) => {
              props.onUpsert(form);
              setEditorOpen(false);
              setEditingId(null);
              setPrefill(null);
            }}
            prefill={prefill}
            editingId={editingId}
            onCancel={() => { setEditorOpen(false); setEditingId(null); setPrefill(null); }}
          />
        </div>
      )}

      {csvMapOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={() => !csvImporting && setCsvMapOpen(false)} />
          <div className="relative w-full max-w-xl rounded-2xl bg-[var(--vc-panel)] border border-[var(--vc-border)] shadow-2xl flex flex-col max-h-[92vh]">

            {/* Header */}
            <div className="px-6 pt-6 pb-4 border-b border-[var(--vc-border)]">
              <div className="flex items-center justify-between gap-3">
                <div>
                  <h2 className="text-base font-bold text-[var(--vc-text)]">Map CSV Columns</h2>
                  <p className="mt-0.5 text-xs text-[var(--vc-muted)]">
                    {csvAllRows.length} rows &middot; {csvHeaders.length} columns detected — match each vault field to your CSV column
                  </p>
                </div>
                <button type="button" disabled={csvImporting} onClick={() => setCsvMapOpen(false)}
                  className="rounded-lg p-1.5 text-[var(--vc-muted)] hover:text-[var(--vc-text)] hover:bg-[var(--vc-panel-2)] transition">✕</button>
              </div>
            </div>

            <div className="overflow-y-auto px-6 py-4 space-y-5">

              {/* Field mapping rows */}
              <div className="space-y-2">
                {VAULT_FIELDS.map(({ key, label, hint }) => (
                  <div key={key} className="flex items-center gap-3">
                    <div className="w-24 shrink-0">
                      <div className="text-xs font-semibold text-[var(--vc-text)]">{label}</div>
                      <div className="text-[11px] text-[var(--vc-muted-2)]">{hint}</div>
                    </div>
                    <select
                      value={fieldMap[key]}
                      onChange={(e) => setFieldMap((m) => ({ ...m, [key]: e.target.value }))}
                      disabled={csvImporting}
                      className="flex-1 rounded-xl bg-[var(--vc-panel-2)] border border-[var(--vc-border)] px-3 py-2 text-sm text-[var(--vc-text)] outline-none focus:border-teal-500 focus:ring-1 focus:ring-teal-500/30 transition disabled:opacity-50"
                    >
                      <option value="">— skip —</option>
                      {csvHeaders.map((h) => (
                        <option key={h} value={h}>{h}</option>
                      ))}
                    </select>
                    <div className="w-5 shrink-0 text-center text-sm">
                      {fieldMap[key] ? <span className="text-emerald-500">✓</span> : <span className="text-[var(--vc-muted-2)]">–</span>}
                    </div>
                  </div>
                ))}
              </div>

              {/* Live preview */}
              {csvAllRows.length > 0 && (
                <div>
                  <div className="mb-2 text-xs font-semibold uppercase tracking-wide text-[var(--vc-muted)]">Preview — first 3 rows</div>
                  <div className="overflow-x-auto rounded-xl border border-[var(--vc-border)]">
                    <table className="w-full text-xs">
                      <thead>
                        <tr className="border-b border-[var(--vc-border)] bg-[var(--vc-panel-2)]">
                          {VAULT_FIELDS.filter((f) => fieldMap[f.key]).map((f) => (
                            <th key={f.key} className="px-3 py-2 text-left font-semibold text-[var(--vc-muted)] whitespace-nowrap">{f.label}</th>
                          ))}
                          {VAULT_FIELDS.every((f) => !fieldMap[f.key]) && (
                            <th className="px-3 py-2 text-left text-[var(--vc-muted-2)]">No columns mapped yet</th>
                          )}
                        </tr>
                      </thead>
                      <tbody>
                        {csvAllRows.slice(0, 3).map((row, i) => (
                          <tr key={i} className={`border-b border-[var(--vc-border)] last:border-0 ${i % 2 === 1 ? 'bg-[var(--vc-panel-2)]/40' : ''}`}>
                            {VAULT_FIELDS.filter((f) => fieldMap[f.key]).map((f) => (
                              <td key={f.key} className="max-w-[140px] truncate px-3 py-2 text-[var(--vc-text)]">
                                {f.key === 'password' && row[fieldMap[f.key]]
                                  ? '••••••••'
                                  : (row[fieldMap[f.key]] || <span className="text-[var(--vc-muted-2)]">—</span>)}
                              </td>
                            ))}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>

            {/* Footer */}
            <div className="px-6 py-4 border-t border-[var(--vc-border)] flex items-center justify-between gap-3">
              <button type="button" disabled={csvImporting} onClick={() => setCsvMapOpen(false)}
                className="rounded-xl border border-[var(--vc-border)] bg-[var(--vc-panel-2)] px-4 py-2.5 text-sm font-medium text-[var(--vc-muted)] hover:text-[var(--vc-text)] disabled:opacity-50 transition">
                Cancel
              </button>
              <button
                type="button"
                disabled={csvImporting || !fieldMap.title && !fieldMap.username}
                onClick={async () => {
                  setCsvImporting(true);
                  try {
                    const t = nowIso();
                    const items: VaultItem[] = csvAllRows.map((r) => {
                      const title    = fieldMap.title    ? (r[fieldMap.title]    ?? '') : '';
                      const username = fieldMap.username ? (r[fieldMap.username] ?? '') : '';
                      const password = fieldMap.password ? (r[fieldMap.password] ?? '') : '';
                      const url      = fieldMap.url      ? (r[fieldMap.url]      ?? '') : '';
                      const host     = fieldMap.host     ? (r[fieldMap.host]     ?? '') : '';
                      const category = fieldMap.category ? (r[fieldMap.category] ?? '') : '';
                      if (!title && !username && !password && !url && !host) return null;
                      const autoCat = autoCategoryFor({ title, host, url });
                      return {
                        id: newId(), type: 'login' as const,
                        title: title || '(no title)',
                        host: host || undefined, username: username || undefined,
                        password: password || undefined, url: url || undefined,
                        category: category || autoCat || undefined,
                        createdAt: t, updatedAt: t,
                      };
                    }).filter(Boolean) as VaultItem[];
                    setLastImportCount(items.length);
                    await props.onImportRows(items);
                    setCsvMapOpen(false);
                    setImportOk(true);
                    setTimeout(() => setImportOk(false), 3000);
                  } catch {
                    setImportError('Import failed. Please try again.');
                  } finally {
                    setCsvImporting(false);
                  }
                }}
                className="rounded-xl bg-teal-700 px-5 py-2.5 text-sm font-semibold text-white hover:bg-teal-800 disabled:opacity-50 disabled:cursor-not-allowed transition"
              >
                {csvImporting ? 'Importing…' : `Import ${csvAllRows.length} row${csvAllRows.length !== 1 ? 's' : ''}`}
              </button>
            </div>
          </div>
        </div>
      )}

      <dialog ref={clearDialog} role="alertdialog" aria-labelledby="clear-title" aria-describedby="clear-description"
        onCancel={event => { if (clearBusy) event.preventDefault(); }}
        className="fixed inset-0 m-auto max-h-[90svh] w-[min(26rem,92vw)] overflow-y-auto rounded-2xl border border-[var(--vc-border)] bg-[var(--vc-panel)] p-6 text-[var(--vc-text)] shadow-2xl backdrop:bg-black/70 backdrop:backdrop-blur-sm">
            <div className="mb-4 grid size-12 place-items-center rounded-2xl bg-red-500/15 text-red-500">
              <svg aria-hidden="true" width="26" height="26" viewBox="0 0 24 24" stroke="currentColor" strokeWidth="2" fill="none" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 3 2 21h20L12 3ZM12 9v5m0 3v.1" />
              </svg>
            </div>
            <h2 id="clear-title" className="text-xl font-semibold">Clear all logins?</h2>
            <p id="clear-description" className="mt-2 text-sm text-[var(--vc-muted)] leading-relaxed">
              This will permanently delete all{' '}
              <span className="font-semibold text-[var(--vc-text)]">
                {props.vault.items.length} saved login{props.vault.items.length !== 1 ? 's' : ''}
              </span>{' '}
              across every group, including logins hidden by filters. <span className="font-semibold text-red-400">This cannot be undone.</span>
            </p>

            <div className="mt-4 rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-3">
              <p className="text-xs font-semibold text-amber-400 mb-2">Step 1 — Save a backup first</p>
              <p className="text-xs text-[var(--vc-muted)] mb-3 leading-relaxed">
                The encrypted ZIP includes your passwords. Keep the ZIP password safe.
              </p>
              <button
                type="button"
                disabled={clearBusy}
                onClick={() => openExport('backup')}
                className="flex items-center gap-2 rounded-lg bg-amber-500/20 border border-amber-500/40 px-3 py-2 text-xs font-semibold text-[var(--vc-text)] hover:bg-amber-500/30 disabled:opacity-50 transition"
              >
                <IconDownload />
                Download ZIP Backup
              </button>
            </div>

            <label className="mt-4 flex cursor-pointer items-start gap-3 rounded-xl border border-[var(--vc-border)] bg-[var(--vc-panel-2)] px-4 py-3 hover:border-indigo-500/50 transition">
              <input
                type="checkbox"
                checked={backupChecked}
                onChange={(e) => setBackupChecked(e.target.checked)}
                disabled={clearBusy}
                className="mt-0.5 h-4 w-4 shrink-0 accent-indigo-500"
              />
              <span className="text-xs text-[var(--vc-muted)] leading-relaxed">
                I have downloaded my backup ZIP and understand that clearing all logins is <span className="font-semibold text-[var(--vc-text)]">permanent and cannot be undone</span>.
              </span>
            </label>

            {clearError && <p role="alert" className="mt-3 text-sm text-red-500">{clearError}</p>}
            <div className="mt-4 flex gap-3">
              <button
                type="button"
                disabled={clearBusy}
                onClick={closeClearConfirm}
                className="flex-1 rounded-xl border border-[var(--vc-border)] bg-[var(--vc-panel-2)] px-4 py-2.5 text-sm font-medium text-[var(--vc-muted)] hover:text-[var(--vc-text)] disabled:opacity-50 transition"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={clearBusy || !backupChecked}
                onClick={async () => {
                  setClearError('');
                  setClearBusy(true);
                  try {
                    await props.onClearAll();
                    clearSelection();
                    setSearch('');
                    setGroup('');
                    setUpdatingGroup(false);
                    setEditorOpen(false);
                    setPrefill(null);
                    clearDialog.current?.close();
                  } catch {
                    setClearError('Could not confirm deletion. Check your connection and reload the vault.');
                  } finally {
                    setClearBusy(false);
                  }
                }}
                className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-xl bg-red-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-red-400 disabled:opacity-60 disabled:cursor-not-allowed transition"
              >
                <IconTrash /> {clearBusy ? 'Clearing…' : 'Clear All'}
              </button>
            </div>
      </dialog>

      {fillToast && (
        <div className="fixed bottom-5 left-1/2 -translate-x-1/2 z-50 flex items-center gap-3 rounded-2xl bg-[var(--vc-panel)] border border-[var(--vc-border)] px-4 py-3 shadow-2xl animate-in fade-in slide-in-from-bottom-2 duration-200">
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-emerald-500/15 text-emerald-500 text-sm">✓</div>
          <div>
            <div className="text-sm font-semibold text-[var(--vc-text)]">Password copied — paste on the site</div>
            {fillToast.username && (
              <div className="mt-0.5 text-xs text-[var(--vc-muted)]">Username: <span className="text-[var(--vc-text)]">{fillToast.username}</span></div>
            )}
          </div>
          <button
            type="button"
            onClick={() => setFillToast(null)}
            className="ml-1 shrink-0 text-[var(--vc-muted)] hover:text-[var(--vc-text)] transition"
            aria-label="Dismiss"
          >
            ✕
          </button>
        </div>
      )}
    </div>
  );
}

// ── Root ───────────────────────────────────────────────────────────────────

export default function Home() {
  const [token, setToken] = useState<string | null>(null);
  const [authEmail, setAuthEmail] = useState('');
  const [authPassword, setAuthPassword] = useState('');
  const [authMode, setAuthMode] = useState<'login' | 'register'>('login');
  const [authError, setAuthError] = useState<string | null>(null);
  const [authBusy, setAuthBusy] = useState(false);

  const [masterPassword, setMasterPassword] = useState('');
  const [unlockPassword, setUnlockPassword] = useState('');
  const [unlockError, setUnlockError] = useState<string | null>(null);
  const [vault, setVault] = useState<VaultBlobV1 | null>(null);
  const [isUnlocked, setIsUnlocked] = useState(false);
  const [remoteEncryptedVault, setRemoteEncryptedVault] = useState<EncryptedVaultV1 | null>(null);
  const [loadingVault, setLoadingVault] = useState(() => {
    if (typeof window === 'undefined') return false;
    return Boolean(window.localStorage.getItem(TOKEN_KEY));
  });
  const [vaultFetchError, setVaultFetchError] = useState(false);
  const [vaultRetry, setVaultRetry] = useState(0);

  const hasRemoteVault = useMemo(() => Boolean(remoteEncryptedVault), [remoteEncryptedVault]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const t = window.localStorage.getItem(TOKEN_KEY);
    if (t) setToken(t);
  }, []);

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    setLoadingVault(true);
    setVaultFetchError(false);
    apiGetVault(token)
      .then((v) => {
        if (cancelled) return;
        setRemoteEncryptedVault(v?.encryptedVault ? v.encryptedVault as EncryptedVaultV1 : null);
      })
      .catch(() => {
        if (!cancelled) {
          setVaultFetchError(true);
          setRemoteEncryptedVault(null);
        }
      })
      .finally(() => { if (!cancelled) setLoadingVault(false); });
    return () => { cancelled = true; };
  }, [token, vaultRetry]);

  async function persist(nextVault: VaultBlobV1, pwd: string) {
    if (!token || !pwd) throw new Error('Unlock the vault before saving.');
    const payload = encryptVault({ ...nextVault, updatedAt: nowIso() }, pwd);
    await apiPutVault(token, payload, 1);
    setRemoteEncryptedVault(payload);
  }

  async function handleAuthSubmit() {
    setAuthError(null);
    if (!authEmail.trim() || !authPassword) { setAuthError('Email and password required.'); return; }
    setAuthBusy(true);
    try {
      const resp = authMode === 'register'
        ? await apiRegister(authEmail.trim(), authPassword)
        : await apiLogin(authEmail.trim(), authPassword);
      window.localStorage.setItem(TOKEN_KEY, resp.token);
      setToken(resp.token);
      setAuthPassword('');
    } catch (e) {
      setAuthError(e instanceof Error ? e.message : 'Auth failed');
    } finally {
      setAuthBusy(false);
    }
  }

  async function handleCreateVault() {
    setUnlockError(null);
    if (!masterPassword || masterPassword.length < 12) { setUnlockError('Master password minimum 12 characters.'); return; }
    const empty = createEmptyVault();
    await persist(empty, masterPassword);
    setVault(empty);
    setIsUnlocked(true);
  }

  function handleUnlock() {
    setUnlockError(null);
    if (!remoteEncryptedVault) { setUnlockError('No vault found. Create new vault.'); return; }
    try {
      const decrypted = decryptVault(remoteEncryptedVault, unlockPassword);
      setVault(decrypted);
      setMasterPassword(unlockPassword);
      setIsUnlocked(true);
      setUnlockPassword('');
    } catch {
      setUnlockError('Wrong master password.');
    }
  }

  const [lockMinutes, setLockMinutes] = useState(5);
  useEffect(() => {
    const load = () => {
      const value = Number(localStorage.getItem('vc_lock_minutes'));
      setLockMinutes([1, 5, 15].includes(value) ? value : 5);
    };
    load();
    window.addEventListener('storage', load);
    return () => window.removeEventListener('storage', load);
  }, []);

  useEffect(() => {
    if (!isUnlocked) return;
    const duration = lockMinutes * 60000;
    let deadline = Date.now() + duration;
    let timer: ReturnType<typeof setTimeout>;
    function check() {
      clearTimeout(timer);
      const remaining = deadline - Date.now();
      if (remaining <= 0) handleLock();
      else timer = setTimeout(check, remaining);
    }
    function activity(event: Event) {
      if (event.isTrusted && Date.now() < deadline) deadline = Date.now() + duration;
      check();
    }
    const events = ['pointerdown', 'pointermove', 'keydown', 'wheel'];
    events.forEach(type => window.addEventListener(type, activity, { passive: true }));
    document.addEventListener('visibilitychange', check);
    window.addEventListener('pageshow', check);
    check();
    return () => {
      clearTimeout(timer);
      events.forEach(type => window.removeEventListener(type, activity));
      document.removeEventListener('visibilitychange', check);
      window.removeEventListener('pageshow', check);
    };
  }, [isUnlocked, lockMinutes]);

  function handleLock() {
    setIsUnlocked(false);
    setVault(null);
    setMasterPassword('');
  }

  function handleLogout() {
    window.localStorage.removeItem(TOKEN_KEY);
    setToken(null); setRemoteEncryptedVault(null); setIsUnlocked(false);
    setVault(null); setMasterPassword(''); setUnlockPassword('');
    setAuthEmail(''); setAuthPassword(''); setAuthError(null);
  }

  async function handleUpsertLogin(form: { id?: string; title: string; host: string; username: string; password: string; url: string; category: string }) {
    if (!vault) return;
    const t = nowIso();
    const nextItems = form.id
      ? vault.items.map((i) => i.id !== form.id ? i : ({
        ...i,
        title: form.title,
        host: form.host || undefined,
        username: form.username || undefined,
        password: form.password || undefined,
        url: form.url || undefined,
        category: form.category || undefined,
        manualGroup: Boolean(form.category),
        updatedAt: t,
      }))
      : ([{
        id: newId(), type: 'login' as const, title: form.title,
        host: form.host || undefined, username: form.username || undefined,
        password: form.password || undefined, url: form.url || undefined,
        category: form.category || undefined,
        manualGroup: Boolean(form.category),
        createdAt: t, updatedAt: t,
      }, ...vault.items]);
    const next = { ...vault, updatedAt: t, items: nextItems };
    setVault(next);
    await persist(next, masterPassword);
  }

  async function handleDelete(id: string) {
    if (!vault) return;
    const next = { ...vault, updatedAt: nowIso(), items: vault.items.filter((i) => i.id !== id) };
    setVault(next);
    await persist(next, masterPassword);
  }

  async function handleClearAll() {
    if (!vault) return;
    const next = { ...vault, updatedAt: nowIso(), items: [] };
    await persist(next, masterPassword);
    setVault(current => current === vault ? next : current);
  }

  async function handleImportRows(items: VaultItem[]) {
    if (!vault) return;
    const next = { ...vault, updatedAt: nowIso(), items: [...items, ...vault.items] };
    setVault(next);
    await persist(next, masterPassword);
  }

  if (!token) {
    return (
      <AuthScreen
        mode={authMode} setMode={setAuthMode}
        email={authEmail} setEmail={setAuthEmail}
        password={authPassword} setPassword={setAuthPassword}
        error={authError} busy={authBusy}
        onSubmit={() => void handleAuthSubmit()}
        onToken={(t) => { setToken(t); setAuthPassword(''); }}
      />
    );
  }

  if (!isUnlocked) {
    return (
      <UnlockScreen
        hasVault={hasRemoteVault} loading={loadingVault}
        fetchError={vaultFetchError}
        onRetry={() => { setVaultFetchError(false); setVaultRetry((c) => c + 1); }}
        password={hasRemoteVault ? unlockPassword : masterPassword}
        setPassword={hasRemoteVault ? setUnlockPassword : setMasterPassword}
        error={unlockError}
        onUnlock={handleUnlock}
        onCreate={() => void handleCreateVault()}
        onLogout={handleLogout}
      />
    );
  }

  return (
    <VaultScreen
      vault={vault ?? createEmptyVault()}
      lockMinutes={lockMinutes}
      changeLockMinutes={(minutes) => {
        localStorage.setItem('vc_lock_minutes', String(minutes));
        setLockMinutes(minutes);
      }}
      onLock={handleLock}
      onUpsert={(form) => void handleUpsertLogin(form)}
      onDelete={(id) => void handleDelete(id)}
      onClearAll={handleClearAll}
      onAddGroup={async name => {
        if (!vault) throw new Error('Vault locked');
        const next = { ...vault, updatedAt: nowIso(), groups: [...(vault.groups ?? []), name] };
        await persist(next, masterPassword);
        setVault(current => current === vault ? next : current);
      }}
      onMove={async (ids, category) => {
        if (!vault) throw new Error('Vault locked');
        const updatedAt = nowIso();
        const items = vault.items.map(item => ids.has(item.id)
          ? { ...item, category: category ?? loginGroup(item), manualGroup: Boolean(category), updatedAt }
          : item);
        const next = { ...vault, items, updatedAt };
        await persist(next, masterPassword);
        setVault(current => current === vault ? next : current);
      }}
      onImportRows={handleImportRows}
      onLogout={handleLogout}
    />
  );
}
