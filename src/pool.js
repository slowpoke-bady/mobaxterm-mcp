// SSH 连接复用池：按会话 id 复用已就绪的连接，减少每次调用的握手延迟。
// 策略：LRU（超过上限淘汰最久未用）+ 空闲超时自动回收 + 传输错误自动剔除。
import { connect as defaultConnect } from './ssh.js';

export function createPool({
  max = 4,
  idleMs = 5 * 60 * 1000,
  connectFn = defaultConnect,
  now = () => Date.now(),
} = {}) {
  const entries = new Map(); // sessionId -> { client, session, lastUsed, reused }

  function evict(sessionId) {
    const entry = entries.get(sessionId);
    if (!entry) return false;
    entries.delete(sessionId);
    try { entry.client.end(); } catch { /* 忽略 */ }
    return true;
  }

  async function get(session, config) {
    const existing = entries.get(session.id);
    if (existing) {
      // 主机/端口/账号发生变化（例如 ini 重新加载后同 id 不应出现，但做防御性校验）
      const same = existing.session.host === session.host && existing.session.port === session.port &&
        (existing.session.username || '') === (session.username || '');
      if (same) {
        existing.reused += 1;
        existing.lastUsed = now();
        // LRU：移到末尾
        entries.delete(session.id);
        entries.set(session.id, existing);
        return existing.client;
      }
      evict(session.id);
    }
    const client = await connectFn(session, config);
    // 连接被动关闭/出错时从池中移除，避免复用失效连接
    client.on('close', () => {
      const e = entries.get(session.id);
      if (e && e.client === client) entries.delete(session.id);
    });
    client.on('error', () => {
      const e = entries.get(session.id);
      if (e && e.client === client) evict(session.id);
    });
    entries.set(session.id, { client, session: { host: session.host, port: session.port, username: session.username }, lastUsed: now(), reused: 0 });
    while (entries.size > Math.max(1, max)) {
      const oldest = entries.keys().next().value;
      evict(oldest);
    }
    return client;
  }

  // 执行出错时调用：丢弃该会话的连接，下次重新握手
  function invalidate(sessionId) {
    return evict(sessionId);
  }

  function sweep() {
    const cutoff = now() - Math.max(1, idleMs);
    let closed = 0;
    for (const [id, e] of [...entries.entries()]) {
      if (e.lastUsed <= cutoff) { evict(id); closed += 1; }
    }
    return closed;
  }

  function closeAll() {
    let closed = 0;
    for (const id of [...entries.keys()]) if (evict(id)) closed += 1;
    return closed;
  }

  // 仅返回非敏感元数据（不包含主机/用户名/凭证）
  function stats() {
    return {
      连接上限: max,
      空闲回收毫秒: idleMs,
      当前连接数: entries.size,
      连接: [...entries.values()].map((e) => ({
        会话ID: e.sessionId,
        端口: e.session.port,
        复用次数: e.reused,
        空闲毫秒: now() - e.lastUsed,
      })),
    };
  }

  return { get, invalidate, sweep, closeAll, stats };
}
