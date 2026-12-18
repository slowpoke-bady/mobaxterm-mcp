// 按需建立 SSH 本地端口转发（等价于 ssh -L）：本地监听端口 → 经 SSH 通道 → 远端目标 host:port。
// 说明：MobaXterm.ini 中默认格式不包含转发配置，因此本功能按需创建，不依赖 ini 字段。
import net from 'node:net';
import crypto from 'node:crypto';

export function createForwardManager({ connectFn } = {}) {
  if (typeof connectFn !== 'function') throw new Error('createForwardManager 需要 connectFn');
  const tunnels = new Map(); // id -> { meta, server, client, sockets }

  const validPort = (v, allowZero = false) => Number.isInteger(v) && v >= (allowZero ? 0 : 1) && v <= 65535;

  async function start({ session, config, localHost = '127.0.0.1', localPort = 0, remoteHost = '127.0.0.1', remotePort }) {
    if (!validPort(localPort, true)) throw new Error('本地端口必须是 0-65535 的整数（0 表示自动分配）');
    if (!validPort(remotePort)) throw new Error('远端端口必须是 1-65535 的整数');
    if (localHost !== '127.0.0.1' && localHost !== '::1' && localHost !== 'localhost') {
      throw new Error('出于安全考虑，本地监听地址仅允许 127.0.0.1 / ::1 / localhost');
    }
    const client = await connectFn(session, config);
    const sockets = new Set();
    const server = net.createServer((socket) => {
      sockets.add(socket);
      let stream = null;
      const destroyBoth = () => {
        try { if (stream) stream.destroy(); } catch { /* 忽略 */ }
        try { socket.destroy(); } catch { /* 忽略 */ }
      };
      socket.on('close', () => {
        sockets.delete(socket);
        try { if (stream) stream.destroy(); } catch { /* 忽略 */ }
      });
      socket.on('error', destroyBoth);
      client.forwardOut('127.0.0.1', socket.remotePort || 0, remoteHost, remotePort, (err, s) => {
        if (err) { socket.destroy(); return; }
        stream = s;
        if (socket.destroyed) { try { s.destroy(); } catch { /* 忽略 */ } return; }
        s.on('error', destroyBoth);
        s.on('close', () => { try { socket.destroy(); } catch { /* 忽略 */ } });
        socket.pipe(s).pipe(socket);
      });
    });
    try {
      await new Promise((resolve, reject) => {
        const onError = (e) => reject(e);
        server.once('error', onError);
        server.listen(localPort, localHost, () => { server.removeListener('error', onError); resolve(); });
      });
    } catch (e) {
      try { client.end(); } catch { /* 忽略 */ }
      throw new Error(`本地端口监听失败：${e.message}`);
    }
    const actualPort = server.address().port;
    const id = `f${crypto.randomBytes(4).toString('hex')}`;
    const meta = {
      id,
      会话ID: session.id,
      会话名称: session.name,
      本地监听: `${localHost}:${actualPort}`,
      本地端口: actualPort,
      远端目标: `${remoteHost}:${remotePort}`,
      创建时间: new Date().toISOString(),
    };
    tunnels.set(id, { meta, server, client, sockets });
    return meta;
  }

  function list() {
    return [...tunnels.values()].map((t) => ({ ...t.meta, 当前连接数: t.sockets.size }));
  }

  async function stop(id) {
    const targets = id ? [id].filter((x) => tunnels.has(x)) : [...tunnels.keys()];
    let stopped = 0;
    for (const key of targets) {
      const t = tunnels.get(key);
      tunnels.delete(key);
      for (const s of t.sockets) { try { s.destroy(); } catch { /* 忽略 */ } }
      await new Promise((resolve) => { try { t.server.close(() => resolve()); } catch { resolve(); } });
      try { t.client.end(); } catch { /* 忽略 */ }
      stopped += 1;
    }
    return { 已停止: stopped, 剩余: tunnels.size };
  }

  return { start, list, stop, size: () => tunnels.size };
}
