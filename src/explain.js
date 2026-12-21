// 授权弹窗的「用途说明」：把待执行的命令/上传文件翻译成用户能看懂的中文，
// 让用户在点「授权」前知道这次操作到底会做什么。纯本地静态分析，不执行任何命令。
import fs from 'node:fs';
import path from 'node:path';
import { parseCommandSegments } from './safety.js';

// 前置包装命令：真正要执行的是它们后面的主命令
const PREFIXES = new Set([
  'sudo', 'nohup', 'time', 'env', 'nice', 'ionice', 'stdbuf', 'watch',
  'command', 'builtin', 'exec', 'setsid', 'timeout', 'chronic',
]);

const MAX_TARGET = 70;

function truncate(text, max = MAX_TARGET) {
  const s = String(text ?? '').replace(/\s+/g, ' ').trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

function base(token) {
  return String(token || '').replace(/^.*[\\/]/, '');
}

function wrapTarget(token) {
  const t = truncate(token);
  return /\s/.test(t) ? `「${t}」` : t;
}

function isOption(a) {
  return typeof a === 'string' && a.startsWith('-');
}

// 剥掉环境变量赋值与 sudo/nohup/timeout 等前缀，拿到真正的主命令词数组
function stripPrefixes(words) {
  const w = words.slice();
  while (w.length) {
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w[0])) { w.shift(); continue; }
    const cmd = base(w[0]);
    if (!PREFIXES.has(cmd)) break;
    w.shift();
    if (cmd === 'timeout' && w.length && /^\d/.test(w[0])) w.shift();
    if (cmd === 'nice' && w[0] === '-n' && w.length > 1) w.shift(), w.shift();
    while (w.length && isOption(w[0])) {
      const opt = w.shift();
      // 带独立参数值的常见选项：-u user / -g group / -n 数字 等
      if (['-u', '-g', '-n', '-k', '-s'].includes(opt) && w.length && !isOption(w[0])) w.shift();
    }
  }
  return w;
}

function positionals(args) {
  return args.filter((a) => !isOption(a));
}

function firstPositional(args) {
  return positionals(args)[0];
}

function optValue(args, names) {
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    for (const n of names) {
      if (a === n) return args[i + 1] ?? '';
      if (a.startsWith(n + '=')) return a.slice(n.length + 1);
    }
  }
  return '';
}

function joinTargets(tokens) {
  const picked = tokens.filter(Boolean).slice(0, 2).map(wrapTarget);
  return picked.join(' ');
}

const LANG_LABEL = {
  python: 'Python', python3: 'Python', node: 'Node.js', nodejs: 'Node.js',
  perl: 'Perl', ruby: 'Ruby', php: 'PHP', lua: 'Lua',
};

// 把单段命令翻译成一句中文用途说明
function describeSegment(rawWords) {
  const words = stripPrefixes(rawWords);
  if (!words.length) return '';
  const cmd = base(words[0]);
  const args = words.slice(1);
  const pos = positionals(args);
  const p0 = pos[0] || '';
  const p1 = pos[1] || '';

  switch (cmd) {
    case 'rm': {
      const recursive = args.some((a) => a === '--recursive' || /^-[a-zA-Z]*[rR]/.test(a));
      const force = args.some((a) => a === '--force' || /^-[a-zA-Z]*f/.test(a));
      return `删除${recursive ? '目录及其内容' : '文件'}${p0 ? `：${joinTargets(pos)}` : ''}${force ? '（强制，不提示）' : ''}`;
    }
    case 'rmdir': return `删除空目录${p0 ? `：${joinTargets(pos)}` : ''}`;
    case 'mkdir': {
      const parents = args.some((a) => a === '-p' || a === '--parents' || /^-[a-zA-Z]*p/.test(a));
      return `${parents ? '递归创建目录' : '创建目录'}${p0 ? `：${joinTargets(pos)}` : ''}`;
    }
    case 'touch': return `创建空文件或更新文件修改时间${p0 ? `：${joinTargets(pos)}` : ''}`;
    case 'cp': return `复制文件${p0 ? `：${wrapTarget(p0)}${p1 ? ` → ${wrapTarget(p1)}` : ''}` : ''}`;
    case 'mv': return `移动/重命名${p0 ? `：${wrapTarget(p0)}${p1 ? ` → ${wrapTarget(p1)}` : ''}` : ''}`;
    case 'ln': return `创建文件链接${p0 ? `：${joinTargets(pos)}` : ''}`;
    case 'chmod': return `修改文件权限${p0 ? `（${wrapTarget(p0)}）` : ''}${p1 ? `：${wrapTarget(p1)}` : ''}`;
    case 'chown': return `修改文件所有者${p0 ? `（${wrapTarget(p0)}）` : ''}${p1 ? `：${wrapTarget(p1)}` : ''}`;
    case 'chgrp': return `修改文件所属组${p0 ? `：${joinTargets(pos)}` : ''}`;
    case 'chattr': return `修改文件扩展属性${p0 ? `：${joinTargets(pos)}` : ''}`;
    case 'sed': {
      const inPlace = args.some((a) => a === '-i' || a.startsWith('-i') || a === '--in-place' || a.startsWith('--in-place='));
      return inPlace
        ? `原地修改文件${p1 ? `：${wrapTarget(p1)}` : p0 ? `：${wrapTarget(p0)}` : ''}`
        : '用 sed 处理文本（默认输出到标准输出）';
    }
    case 'awk': case 'gawk': case 'mawk': return '用 awk 处理文本';
    case 'tee': return `把输入内容写入文件${p0 ? `：${joinTargets(pos)}` : ''}`;
    case 'truncate': return `截断文件${p0 ? `：${joinTargets(pos)}` : ''}`;
    case 'dd': {
      const of = args.find((a) => a.startsWith('of='));
      return `按块读写/复制数据${of ? `，写入 ${wrapTarget(of.slice(3))}` : ''}`;
    }
    case 'tar': {
      const extract = args.some((a) => /^-[a-zA-Z]*x/.test(a) || a === '--extract' || a === '-x');
      const create = args.some((a) => /^-[a-zA-Z]*c/.test(a) || a === '--create' || a === '-c');
      const file = optValue(args, ['-f', '--file']) || pos[0];
      const action = extract ? '解压归档包' : create ? '打包文件' : '处理归档包';
      return `${action}${file ? `（${wrapTarget(file)}）` : ''}`;
    }
    case 'unzip': return `解压 zip 压缩包${p0 ? `：${wrapTarget(p0)}` : ''}`;
    case 'zip': case 'gzip': case 'bzip2': case 'xz': return `压缩/打包文件${p0 ? `：${joinTargets(pos)}` : ''}`;
    case 'gunzip': case 'bunzip2': case 'unxz': case 'uncompress': return `解压文件${p0 ? `：${joinTargets(pos)}` : ''}`;
    case 'kill': {
      const force = args.includes('-9') || args.includes('-KILL') || args.includes('-SIGKILL');
      const soft = args.includes('-TERM') || args.includes('-15');
      const pids = joinTargets(pos);
      return `终止进程${pids ? `（PID ${pids}）` : ''}${force ? '，强制发送 KILL 信号' : soft ? '，发送 TERM 结束信号' : ''}`;
    }
    case 'killall': case 'pkill': return `按名称终止进程${p0 ? `：${joinTargets(pos)}` : ''}`;
    case 'systemctl': {
      const sub = p0;
      const unit = p1 ? wrapTarget(p1) : '';
      const map = {
        start: '启动 systemd 服务', stop: '停止 systemd 服务', restart: '重启 systemd 服务',
        reload: '重新加载 systemd 服务配置', 'try-restart': '重启 systemd 服务',
        enable: '设置 systemd 服务开机自启', disable: '取消 systemd 服务开机自启',
        'daemon-reload': '重新加载 systemd 服务配置', status: '查看 systemd 服务状态',
        'is-active': '查询 systemd 服务是否运行', mask: '屏蔽 systemd 服务', unmask: '取消屏蔽 systemd 服务',
      };
      const desc = map[sub] || `执行 systemctl ${sub || ''}`.trim();
      return `${desc}${unit ? `：${unit}` : ''}`;
    }
    case 'service': return `对系统服务执行操作${pos.length ? `：${joinTargets(pos)}` : ''}`;
    case 'journalctl': return '查看系统/服务日志';
    case 'docker': case 'podman': case 'nerdctl': {
      const sub = p0;
      const target = pos[1] ? wrapTarget(pos[1]) : '';
      const map = {
        run: '创建并启动容器', start: '启动容器', stop: '停止容器', restart: '重启容器',
        rm: '删除容器', kill: '强制终止容器', rmi: '删除镜像', pull: '拉取镜像', push: '推送镜像',
        build: '构建容器镜像', exec: '在容器内执行命令', logs: '查看容器日志', ps: '查看容器列表',
        images: '查看镜像列表', cp: '在容器与主机间复制文件', inspect: '查看容器/镜像详情',
        login: '登录镜像仓库', tag: '给镜像打标签', compose: '管理 Compose 服务',
        network: '管理容器网络', volume: '管理容器数据卷', save: '导出镜像', load: '导入镜像',
      };
      const desc = map[sub] || `执行 ${cmd} ${sub || ''}`.trim();
      return `${desc}${target ? `：${target}` : ''}`;
    }
    case 'kubectl': {
      const sub = p0;
      const target = pos[1] ? wrapTarget(pos[1]) : '';
      const map = {
        get: '查询 Kubernetes 资源', describe: '查看 Kubernetes 资源详情', apply: '应用 Kubernetes 资源配置',
        delete: '删除 Kubernetes 资源', scale: '调整副本数', rollout: '管理滚动发布',
        logs: '查看 Pod 日志', exec: '在 Pod 内执行命令', 'port-forward': '转发 Pod 端口',
        create: '创建 Kubernetes 资源', patch: '修改 Kubernetes 资源', edit: '编辑 Kubernetes 资源',
        cp: '在 Pod 与主机间复制文件',
      };
      const desc = map[sub] || `执行 kubectl ${sub || ''}`.trim();
      return `${desc}${target ? `：${target}` : ''}`;
    }
    case 'git': {
      const sub = p0;
      const map = {
        status: '查看 Git 工作区状态', log: '查看 Git 提交历史', diff: '查看 Git 改动差异',
        pull: '拉取远程代码并合并', push: '推送提交到远程仓库', fetch: '获取远程更新',
        checkout: '切换分支/恢复文件', switch: '切换分支', reset: '重置 Git 工作区/提交',
        add: '把改动加入暂存区', commit: '提交 Git 变更', clone: '克隆仓库', merge: '合并分支',
        rebase: '变基分支', stash: '暂存未提交的改动', clean: '清理未跟踪文件',
      };
      const desc = map[sub] || `执行 git ${sub || ''}`.trim();
      const rest = pos.slice(1, 2).map(wrapTarget).join(' ');
      return `${desc}${rest ? `：${rest}` : ''}`;
    }
    case 'apt': case 'apt-get': case 'dnf': case 'yum': case 'apk': case 'dpkg': {
      const sub = p0;
      const pkg = joinTargets(pos.slice(1, 3));
      const map = {
        install: '安装软件包', remove: '卸载软件包', purge: '卸载并清除配置', autoremove: '自动清理无用软件包',
        update: '刷新软件源列表', upgrade: '升级已安装的软件包', 'dist-upgrade': '升级系统软件包',
        search: '搜索软件包', 'full-upgrade': '升级系统软件包',
      };
      return `${map[sub] || `执行 ${cmd} ${sub || ''}`.trim()}${pkg ? `：${pkg}` : ''}`;
    }
    case 'pip': case 'pip3': case 'conda': case 'npm': case 'yarn': case 'pnpm': {
      const sub = p0;
      const pkg = joinTargets(pos.slice(1, 3));
      const map = {
        install: '安装软件包', 'i': '安装软件包', uninstall: '卸载软件包', remove: '卸载软件包',
        update: '更新软件包', upgrade: '升级软件包', run: '运行脚本', build: '构建项目',
        publish: '发布包', list: '列出已安装的包', ci: '按锁文件安装依赖', add: '添加依赖',
      };
      return `${map[sub] || `执行 ${cmd} ${sub || ''}`.trim()}${pkg ? `：${pkg}` : ''}`;
    }
    case 'curl': {
      const out = optValue(args, ['-o', '--output']);
      const url = args.find((a) => /^https?:\/\//i.test(a)) || '';
      if (out || args.includes('-O') || args.includes('--remote-name')) return `下载文件${url ? `：${wrapTarget(url)}` : ''}${out ? ` → ${wrapTarget(out)}` : ''}`;
      return `发送 HTTP 请求${url ? `：${wrapTarget(url)}` : ''}`;
    }
    case 'wget': return `下载文件${p0 ? `：${joinTargets(pos.slice(0, 1))}` : ''}`;
    case 'ssh': return `通过 SSH 连接其他主机${pos.length ? `：${joinTargets(pos.slice(0, 1))}` : ''}`;
    case 'scp': return `在主机间复制文件${pos.length >= 2 ? `：${wrapTarget(pos[0])} → ${wrapTarget(pos[pos.length - 1])}` : ''}`;
    case 'sftp': case 'ftp': return `通过 ${cmd.toUpperCase()} 传输文件${pos.length ? `：${wrapTarget(pos[0])}` : ''}`;
    case 'rsync': return `同步/复制文件${pos.length >= 2 ? `：${wrapTarget(pos[0])} → ${wrapTarget(pos[pos.length - 1])}` : ''}`;
    case 'nc': case 'ncat': case 'socat': case 'telnet': return '建立网络连接/数据传输';
    case 'java': {
      // -jar 后第一个非选项参数才是 jar 包路径（-jar 与包名之间可能夹着 -D 参数）
      const jarIdx = args.indexOf('-jar');
      const jar = jarIdx >= 0 ? (positionals(args.slice(jarIdx + 1))[0] || '') : '';
      if (jar) return `启动 Java 程序：${wrapTarget(jar)}`;
      return `运行 Java 程序${p0 ? `：${wrapTarget(p0)}` : ''}`;
    }
    case 'python': case 'python3': case 'node': case 'nodejs':
    case 'perl': case 'ruby': case 'php': case 'lua': {
      const lang = LANG_LABEL[cmd] || cmd;
      if (args.includes('-c') || args.includes('-e') || args.includes('-r')) return `执行一段 ${lang} 代码`;
      if (p0 && !isOption(p0)) return `运行 ${lang} 脚本：${wrapTarget(p0)}`;
      return `启动 ${lang} 解释器`;
    }
    case 'sh': case 'bash': case 'zsh': case 'dash': case 'ksh': case 'fish': {
      if (args.includes('-c')) return '执行一段 Shell 命令字符串';
      if (p0 && !isOption(p0)) return `运行 Shell 脚本：${wrapTarget(p0)}`;
      return '启动 Shell';
    }
    case 'source': case '.': return `在当前 Shell 中加载并执行脚本${p0 ? `：${wrapTarget(p0)}` : ''}`;
    case 'echo': case 'printf': return '输出一段文本';
    case 'cat': case 'head': case 'tail': case 'less': case 'more': case 'nl': case 'tac':
      return `查看文件内容${pos.length ? `：${joinTargets(pos)}` : ''}`;
    case 'ls': case 'll': case 'dir':
      return `列出目录内容${pos.length ? `：${joinTargets(pos)}` : ''}`;
    case 'find': {
      const del = args.includes('-delete');
      const exec = args.some((a) => a === '-exec' || a === '-execdir' || a === '-ok');
      return `查找文件${p0 ? `：${wrapTarget(p0)}` : ''}${del ? '，并删除匹配项' : ''}${exec ? '，并对匹配项执行命令' : ''}`;
    }
    case 'grep': case 'egrep': case 'fgrep': case 'rg':
      return `搜索文本${p0 ? `：${wrapTarget(p0)}` : ''}`;
    case 'ps': case 'pstree': return '查看进程列表';
    case 'top': case 'htop': return '实时查看进程与资源占用';
    case 'free': return '查看内存使用情况';
    case 'df': return '查看磁盘空间使用情况';
    case 'du': return '统计目录/文件占用空间';
    case 'uptime': return '查看系统运行时长与负载';
    case 'cd': return `切换工作目录${p0 ? `：${wrapTarget(p0)}` : ''}`;
    case 'export': case 'set': case 'unset': return '设置/修改环境变量';
    case 'mysql': case 'mariadb': case 'psql': case 'sqlite3': case 'redis-cli': case 'mongosh': case 'mongo':
      return `连接数据库并执行操作（${cmd}）`;
    case 'iptables': case 'iptables-save': case 'iptables-restore': case 'ip6tables':
    case 'firewall-cmd': case 'nft': case 'ufw':
      return '查看或修改防火墙规则';
    case 'mount': return `挂载文件系统${pos.length ? `：${joinTargets(pos)}` : ''}`;
    case 'umount': return `卸载文件系统${p0 ? `：${wrapTarget(p0)}` : ''}`;
    case 'useradd': case 'userdel': case 'usermod': case 'passwd':
    case 'groupadd': case 'groupdel': case 'gpasswd':
      return `修改系统用户/账号（${cmd}）${p0 ? `：${wrapTarget(p0)}` : ''}`;
    case 'crontab': return `管理定时任务${p0 ? `：${wrapTarget(p0)}` : ''}`;
    case 'hostname': case 'hostnamectl': return '查看或修改主机名';
    case 'date': case 'timedatectl': return '查看或设置系统时间';
    case 'sysctl': return '查看或修改内核参数';
    case 'modprobe': case 'rmmod': case 'insmod': return '加载/卸载内核模块';
    case 'shutdown': case 'reboot': case 'poweroff': case 'halt': case 'init': return '关机或重启主机';
    case 'chroot': return '切换根目录执行命令';
    case 'xargs': return `批量执行后续命令（xargs ${joinTargets(args.slice(0, 3))}）`;
    case 'env': return '查看/设置环境变量并运行命令';
    case 'cpio': return '打包/解包归档数据';
    default: {
      const shown = args.slice(0, 2).filter((a) => a && !isOption(a)).map(wrapTarget).join(' ');
      return `执行命令 ${cmd}${shown ? ` ${shown}` : ''}`;
    }
  }
}

// 解释一条（可能由管道/分号/&& 组成的）远程命令：返回中文用途说明
export function explainCommand(command) {
  const text = String(command ?? '').trim();
  if (!text) return '（空命令）';
  let segments;
  try {
    segments = parseCommandSegments(text);
  } catch {
    segments = [];
  }
  const descriptions = [];
  for (const words of segments) {
    const d = describeSegment(words);
    if (d && !descriptions.includes(d)) descriptions.push(d);
  }
  if (!descriptions.length) return `执行自定义命令：${truncate(text, 100)}`;
  const shown = descriptions.slice(0, 4);
  const more = descriptions.length > 4 ? `；等 ${descriptions.length} 步操作` : '';
  return `${shown.join('；')}${more}`;
}

const EXT_LABEL = {
  '.sh': 'Shell 脚本', '.bash': 'Shell 脚本', '.zsh': 'Shell 脚本',
  '.py': 'Python 脚本', '.js': 'JavaScript 脚本', '.mjs': 'JavaScript 脚本', '.cjs': 'JavaScript 脚本',
  '.ts': 'TypeScript 脚本', '.java': 'Java 源文件', '.sql': 'SQL 脚本', '.xml': 'XML 配置',
  '.yml': 'YAML 配置', '.yaml': 'YAML 配置', '.json': 'JSON 配置', '.properties': '配置属性文件',
  '.conf': '配置文件', '.cfg': '配置文件', '.ini': 'INI 配置', '.env': '环境变量文件',
  '.md': 'Markdown 文档', '.txt': '文本文件', '.service': 'systemd 服务单元',
  '.html': 'HTML 文件', '.css': 'CSS 文件', '.vue': 'Vue 组件', '.go': 'Go 源文件',
  '.rb': 'Ruby 脚本', '.php': 'PHP 脚本', '.pl': 'Perl 脚本', '.lua': 'Lua 脚本', '.toml': 'TOML 配置',
  '.jar': 'Java 可执行包（JAR）', '.zip': 'ZIP 压缩包', '.tar': 'TAR 归档',
};
const TEXT_EXT = new Set([
  '.sh', '.bash', '.zsh', '.py', '.js', '.mjs', '.cjs', '.ts', '.java', '.sql',
  '.xml', '.yml', '.yaml', '.json', '.properties', '.conf', '.cfg', '.ini', '.env',
  '.md', '.txt', '.service', '.html', '.css', '.vue', '.go', '.rb', '.php', '.pl',
  '.lua', '.toml', '.csv',
]);
const PREVIEW_BYTES = 32 * 1024;
const PREVIEW_LINES = 5;

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} 字节`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

// 从文本文件头部提取几行可读内容（注释优先保留，跳过 shebang），让用户知道文件大致做什么
function previewTextFile(file, size) {
  if (size === 0) return ['（空文件）'];
  let buf;
  try {
    const fd = fs.openSync(file, 'r');
    try {
      const len = Math.min(size, PREVIEW_BYTES);
      buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, 0);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return [];
  }
  // 含 NUL 字节视为二进制，不做文本摘要
  if (buf.subarray(0, 4096).includes(0)) return ['（二进制文件，不显示内容摘要）'];
  const lines = buf.toString('utf8').split(/\r?\n/);
  const picked = [];
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith('#!')) continue; // shebang 解释器行信息量不大
    picked.push(truncate(line, 90));
    if (picked.length >= PREVIEW_LINES) break;
  }
  if (!picked.length) return ['（文件前部没有可显示的非空行）'];
  const truncatedHint = size > PREVIEW_BYTES ? '（仅取文件头部）' : '';
  return [`内容节选${truncatedHint}：`, ...picked.map((l) => `  ${l}`)];
}

// 说明上传操作：把本机文件写入远程哪里、会不会覆盖、本机文件是什么内容
export function explainUpload(localPath, remotePath) {
  const remote = remotePath ? `到远程路径 ${remotePath}` : '到远程服务器';
  const lines = [];
  let stat = null;
  try { stat = fs.statSync(localPath); } catch { /* 路径不存在或无法访问 */ }

  if (!stat) {
    lines.push(`通过 SFTP 把本机文件写入${remote}（本机路径当前不存在或无法读取）`);
    return lines.join('\n');
  }
  if (stat.isDirectory()) {
    lines.push(`通过 SFTP 把本机目录递归上传${remote}（目录内文件逐个写入，同名文件会被覆盖）`);
    lines.push(`本机目录：${localPath}`);
    return lines.join('\n');
  }

  const ext = path.extname(localPath).toLowerCase();
  const label = EXT_LABEL[ext] || '普通文件';
  lines.push(`通过 SFTP 把本机文件内容写入${remote}（若远端已存在同名文件会被覆盖）`);
  lines.push(`本机文件：${formatSize(stat.size)}，类型：${label}`);
  if (TEXT_EXT.has(ext) || stat.size <= 8192) {
    lines.push(...previewTextFile(localPath, stat.size));
  } else {
    lines.push('（非文本类文件，不显示内容摘要）');
  }
  return lines.join('\n');
}