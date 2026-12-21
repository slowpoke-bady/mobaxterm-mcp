// SSH 端口转发管理器：支持本地转发（等价 ssh -L）、远程转发（等价 ssh -R）
// 与 SOCKS5 动态转发（等价 ssh -D，本地 SOCKS5 服务端，无认证、仅 CONNECT）。
// 每条隧道使用独立 SSH 连接，随隧道关闭或服务退出而断开。
import net from 'node:net';
import crypto from 'node:crypto';

const LOCAL_BINDS = new Set(['127.0.0.1', '::1', 'localhost']);

// 解析 SOCKS5 请求中的目标地址（ATYP: 1=IPv4, 3=域名, 4=IPv6）
export function parseSocks5Address(buf) {
  const atyp = buf[3];
  if (atyp === 1) {
    if (buf.length < 10) return null;
    return { host: [...buf.subarray(4, 8)].join('.'), port: buf.readUInt16BE(8), length: 10, raw: buf.subarray(4, 10) };
  }
  if (atyp === 3) {
    const len = buf[4];
    if (buf.length < 5 + len + 2) return null;
    return { host: buf.subarray(5, 5 + len).toString('latin1'), port: buf.readUInt16BE(5 + len), length: 5 + len + 2, raw: buf.subarray(4, 5 + len + 2) };
  }
  if (atyp === 4) {
    if (buf.length < 22) return null;
    const parts = [];
    for (let i = 4; i < 20; i += 2) parts.push(buf.readUInt16BE(i).toString(16));
    return { host: parts.join(':'), port: buf.readUInt16BE(20), length: 22, raw: buf.subarray(4, 22) };
  }
  return null;
}

export function createForwardManager({ connectFn } = {}) {
  if (typeof connectFn !== 'function') throw new Error('createForwardManager 需要 connectFn');
  const tunnels = new Map(); // id -> { meta, server?, client, sockets, remote? }

  const validPort = (v, allowZero = false) => Number.isInteger(v) && v >= (allowZero ? 0 : 1) && v <= 65535;

  async function startLocal({ session, config, localHost = '127.0.0.1', localPort = 0, remoteHost = '127.0.0.1', remotePort }) {
    if (!validPort(localPort, true)) throw new Error('本地端口必须是 0-65535 的整数（0 表示自动分配）');
    if (!validPort(remotePort)) throw new Error('远端端口必须是 1-65535 的整数');
    if (!LOCAL_BINDS.has(localHost)) {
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
      方向: 'local',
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

  async function startRemote({ session, config, remoteBindHost = '127.0.0.1', remotePort, localHost = '127.0.0.1', localPort }) {
    if (!validPort(remotePort)) throw new Error('远端监听端口必须是 1-65535 的整数');
    if (!validPort(localPort)) throw new Error('本地目标端口必须是 1-65535 的整数');
    if (!LOCAL_BINDS.has(remoteBindHost)) {
      throw new Error('出于安全考虑，远端监听地址仅允许 127.0.0.1 / ::1 / localhost');
    }
    const client = await connectFn(session, config);
    const sockets = new Set();
    client.on('tcp connection', (info, accept, reject) => {
      if (info.destPort !== remotePort) { try { reject(); } catch { /* 忽略 */ } return; }
      let socket;
      try { socket = accept(); } catch { return; }
      sockets.add(socket);
      socket.on('error', () => { /* 忽略 */ });
      const upstream = net.connect({ host: localHost, port: localPort });
      const destroyBoth = () => {
        try { socket.destroy(); } catch { /* 忽略 */ }
        try { upstream.destroy(); } catch { /* 忽略 */ }
      };
      socket.on('close', () => { sockets.delete(socket); destroyBoth(); });
      upstream.on('error', destroyBoth);
      upstream.on('close', destroyBoth);
      socket.pipe(upstream).pipe(socket);
    });
    try {
      await new Promise((resolve, reject) => {
        client.forwardIn(remoteBindHost, remotePort, (err, boundPort) => {
          if (err) reject(err);
          else resolve(boundPort || remotePort);
        });
      });
    } catch (e) {
      try { client.end(); } catch { /* 忽略 */ }
      throw new Error(`远端端口绑定失败（请确认远程主机允许该端口监听且未被占用）：${e.message}`);
    }
    const id = `r${crypto.randomBytes(4).toString('hex')}`;
    const meta = {
      id,
      方向: 'remote',
      会话ID: session.id,
      会话名称: session.name,
      远端监听: `${remoteBindHost}:${remotePort}`,
      远端监听端口: remotePort,
      本地目标: `${localHost}:${localPort}`,
      创建时间: new Date().toISOString(),
    };
    tunnels.set(id, { meta, client, sockets, remote: { bindHost: remoteBindHost, port: remotePort } });
    return meta;
  }

  // SOCKS5 动态转发（等价 ssh -D）：本地 SOCKS5 服务端，无认证、仅支持 CONNECT，
  // 每个连接按客户端请求的目标地址经 SSH 会话 forwardOut 建立通道。
  async function startDynamic({ session, config, localHost = '127.0.0.1', localPort = 0 }) {
    if (!validPort(localPort, true)) throw new Error('本地端口必须是 0-65535 的整数（0 表示自动分配）');
    if (!LOCAL_BINDS.has(localHost)) {
      throw new Error('出于安全考虑，本地监听地址仅允许 127.0.0.1 / ::1 / localhost');
    }
    const client = await connectFn(session, config);
    const sockets = new Set();
    const server = net.createServer((socket) => {
      sockets.add(socket);
      let stream = null;
      let greeted = false;
      const destroyBoth = () => {
        try { if (stream) stream.destroy(); } catch { /* 忽略 */ }
        try { socket.destroy(); } catch { /* 忽略 */ }
      };
      socket.on('close', () => {
        sockets.delete(socket);
        try { if (stream) stream.destroy(); } catch { /* 忽略 */ }
      });
      socket.on('error', destroyBoth);
      socket.on('data', function onData(chunk) {
        if (!greeted) {
          // 握手阶段：VER=5 且客户端至少支持无认证（METHOD 0x00）
          if (chunk[0] !== 5 || !chunk.subarray(2).includes(0)) {
            socket.end(Buffer.from([5, 0xff]));
            return;
          }
          greeted = true;
          socket.write(Buffer.from([5, 0]));
          return;
        }
        // 请求阶段：仅处理 CONNECT（CMD=1）
        socket.removeListener('data', onData);
        if (chunk[0] !== 5 || chunk[1] !== 1) {
          socket.end(Buffer.from([5, 7, 0, 1, 0, 0, 0, 0, 0, 0])); // 不支持的命令
          return;
        }
        const target = parseSocks5Address(chunk);
        if (!target) { socket.destroy(); return; }
        client.forwardOut('127.0.0.1', socket.remotePort || 0, target.host, target.port, (err, s) => {
          if (err) {
            // REP: 1=一般失败, 5=连接被拒; 统一回一般失败
            socket.end(Buffer.from([5, 1, 0, 1, 0, 0, 0, 0, 0, 0]));
            return;
          }
          stream = s;
          if (socket.destroyed) { try { s.destroy(); } catch { /* 忽略 */ } return; }
          // 回复成功，绑定地址回 0.0.0.0:0（对客户端无意义）
          socket.write(Buffer.concat([Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]), Buffer.alloc(0)]));
          s.on('error', destroyBoth);
          s.on('close', () => { try { socket.destroy(); } catch { /* 忽略 */ } });
          socket.pipe(s).pipe(socket);
        });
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
      throw new Error(`SOCKS5 本地端口监听失败：${e.message}`);
    }
    const actualPort = server.address().port;
    const id = `d${crypto.randomBytes(4).toString('hex')}`;
    const meta = {
      id,
      方向: 'dynamic',
      会话ID: session.id,
      会话名称: session.name,
      本地监听: `${localHost}:${actualPort}`,
      本地端口: actualPort,
      说明: 'SOCKS5 动态转发（ssh -D 等价）：客户端连此端口即可按请求目标经 SSH 会话出站',
      创建时间: new Date().toISOString(),
    };
    tunnels.set(id, { meta, server, client, sockets });
    return meta;
  }

  async function start(options) {
    if (options.direction === 'remote') return startRemote(options);
    if (options.direction === 'dynamic') return startDynamic(options);
    return startLocal(options);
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
      if (t.server) {
        await new Promise((resolve) => { try { t.server.close(() => resolve()); } catch { resolve(); } });
      }
      if (t.remote) {
        try {
          await new Promise((resolve) => {
            let done = false;
            const finish = () => { if (!done) { done = true; resolve(); } };
            const timer = setTimeout(finish, 1000);
            try {
              t.client.unforwardIn(t.remote.bindHost, t.remote.port, () => { clearTimeout(timer); finish(); });
            } catch { clearTimeout(timer); finish(); }
          });
        } catch { /* 忽略 */ }
      }
      try { t.client.end(); } catch { /* 忽略 */ }
      stopped += 1;
    }
    return { 已停止: stopped, 剩余: tunnels.size };
  }

  async function stopAll() {
    return stop();
  }

  return { start, list, stop, stopAll, size: () => tunnels.size };
}
