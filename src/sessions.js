import fs from 'node:fs';
import crypto from 'node:crypto';
import iconv from 'iconv-lite';

const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const HOSTNAME_RE = /\b([a-zA-Z0-9_-]+)((?:\.[a-zA-Z0-9_-]+){2,})\b/g;
const EMAIL_RE = /\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;

export function decodeIni(buffer) {
  if (buffer.length >= 2 && buffer[0] === 0xff && buffer[1] === 0xfe) {
    return buffer.toString('utf16le').replace(/^\uFEFF/, '');
  }
  if (buffer.length >= 3 && buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf) {
    return buffer.toString('utf8').replace(/^\uFEFF/, '');
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(buffer);
  } catch {
    // MobaXterm on Chinese Windows writes ANSI/GBK.
    return iconv.decode(buffer, 'gbk');
  }
}

function inferProtocol(port, name) {
  if (port === 3389) return 'rdp';
  if (port === 23) return 'telnet';
  if (port === 5900 || port === 5901) return 'vnc';
  if (port === 21) return 'ftp';
  if ([22, 2222, 2022, 6310].includes(port)) return 'ssh';
  if (/rdp|remote/i.test(name)) return 'rdp';
  return 'ssh';
}

function sessionId(group, name, host, port, username) {
  const seed = [group, name, host, String(port), username].join('\u0000');
  return 'm' + crypto.createHash('sha256').update(seed).digest('hex').slice(0, 14);
}

function parseBookmarkValue(raw) {
  // Known format: #icon#icon%host%port%user%... (67 fields observed).
  const fields = raw.split('%');
  if (fields.length < 4) return null;
  const host = fields[1]?.trim();
  const port = Number(fields[2]);
  const username = fields[3]?.trim();
  if (!host || !Number.isFinite(port) || port < 1 || port > 65535) return null;
  return { host, port, username };
}

export function parseSessions(iniText) {
  const sessions = [];
  const seen = new Set();
  let section = '';
  let subRep = '';

  for (const line of iniText.split(/\r?\n/)) {
    const trimmed = line.trim();
    const header = trimmed.match(/^\[([^\]]+)\]\s*$/);
    if (header) {
      section = header[1];
      subRep = '';
      continue;
    }
    if (!/^Bookmarks(?:_\d+)?$/i.test(section)) continue;

    const eq = trimmed.indexOf('=');
    if (eq < 0) continue;
    const key = trimmed.slice(0, eq).trim();
    const value = trimmed.slice(eq + 1);
    if (key === 'SubRep') { subRep = value.trim(); continue; }
    if (key === 'ImgNum' || !key) continue;

    const parsed = parseBookmarkValue(value);
    if (!parsed) continue;
    const group = subRep || '/';
    const id = sessionId(group, key, parsed.host, parsed.port, parsed.username);
    if (seen.has(id)) continue;
    seen.add(id);

    sessions.push({
      id,
      name: key,
      group,
      host: parsed.host,
      port: parsed.port,
      username: parsed.username,
      protocol: inferProtocol(parsed.port, key),
    });
  }
  return sessions;
}

export function loadSessions(iniPath) {
  return parseSessions(decodeIni(fs.readFileSync(iniPath)));
}

export function maskText(value) {
  if (!value) return '';
  return String(value)
    .replace(EMAIL_RE, (_, user, domain) => `${user.slice(0, 1)}***@${domain.split('.')[0]}***`)
    .replace(IPV4_RE, (ip) => {
      const parts = ip.split('.');
      return `${parts[0]}.${parts[1]}.*.*`;
    })
    .replace(HOSTNAME_RE, (_, first, rest) => `${first}${rest.split('.').map(() => '.*').join('')}`);
}

export function publicSession(session, reveal = false) {
  if (reveal) return { ...session };
  return {
    id: session.id,
    name: maskText(session.name),
    group: maskText(session.group),
    port: session.port,
    username: session.username ? '***' : '',
    protocol: session.protocol,
  };
}

export function findSession(sessions, ref) {
  if (!ref) return null;
  const exact = sessions.find((s) => s.id === ref);
  if (exact) return exact;
  const nameMatches = sessions.filter((s) => s.name === ref || `${s.group}/${s.name}` === ref);
  if (nameMatches.length === 1) return nameMatches[0];
  if (nameMatches.length > 1) {
    const err = new Error(`Ambiguous session reference: ${maskText(ref)}`);
    err.candidates = nameMatches.map((s) => publicSession(s));
    throw err;
  }
  return null;
}
