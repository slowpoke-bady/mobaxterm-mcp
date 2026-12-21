// 命令安全分级：危险命令永拒绝；只读查询自动放行；其他改动类命令需用户授权。
// 分级结果：{ level: 'allow' | 'confirm' | 'deny', reasons: string[] }
// - allow  ：只读查询，直接执行
// - confirm：非只读（写入/修改/安装/服务操作等），必须经用户授权
// - deny   ：高危破坏性操作，任何情况下都不执行

const SYSTEM_ROOTS = [
  '/', '/bin', '/boot', '/dev', '/etc', '/home', '/lib', '/lib64',
  '/opt', '/proc', '/root', '/sbin', '/srv', '/sys', '/usr', '/var',
];

// 纯只读白名单：无论参数如何都不会改动远端状态，直接放行。
// 注意：白名单刻意保持保守，未列出的命令一律需授权（fail-safe）。
const SIMPLE_READONLY = new Set([
  'ls', 'll', 'dir', 'pwd', 'cat', 'head', 'tail', 'less', 'more',
  'grep', 'egrep', 'fgrep', 'rg', 'wc', 'cut', 'tr', 'fold', 'column',
  'diff', 'cmp', 'comm', 'rev', 'nl', 'tac', 'stat', 'file', 'readlink', 'realpath',
  'dirname', 'basename', 'md5sum', 'sha1sum', 'sha256sum', 'sha512sum', 'cksum',
  'base64', 'strings', 'od', 'hexdump', 'du', 'df',
  'ps', 'pstree', 'top', 'htop', 'uptime', 'free', 'vmstat', 'iostat', 'mpstat',
  'uname', 'whoami', 'id', 'who', 'w', 'last', 'lastlog', 'groups', 'logname', 'users',
  'cal', 'lscpu', 'lsblk', 'lsusb', 'lspci', 'lsof', 'lsns', 'findmnt', 'blkid', 'lsmod',
  'pidof', 'pgrep', 'printenv', 'locale', 'which', 'type', 'whereis', 'getent', 'hostid',
  'test', 'true', 'false', 'echo', 'printf', 'seq', 'tput', 'clear', 'tty', 'sleep',
  'ss', 'netstat', 'dig', 'nslookup', 'host', 'ping', 'ping6',
  'traceroute', 'tracepath', 'mtr', 'ulimit', 'umask', 'nproc', 'arch', 'lsattr', 'getconf',
  'zcat', 'zgrep', 'zgrep6',
]);

// 审计型白名单：只读是默认行为，但某些参数会写文件/改配置，必须在 switch 中逐一审查。
// 未在 switch 中覆盖到的命令一律按需授权处理，不允许落到默认放行。
const AUDITED_READONLY = new Set([
  'find', 'sed', 'awk', 'gawk', 'mawk',
  'sort', 'uniq', 'tree', 'xxd',
  'systemctl', 'service', 'journalctl',
  'docker', 'podman', 'nerdctl', 'kubectl', 'git',
  'curl', 'ip', 'route', 'ifconfig', 'arp', 'ethtool', 'iwconfig', 'nmcli',
  'date', 'hostname', 'hostnamectl', 'timedatectl', 'crontab',
  'iptables', 'nft', 'ufw', 'swapon',
  'dpkg', 'dpkg-query', 'rpm', 'pip', 'pip3', 'conda', 'npm', 'yarn', 'pnpm',
  'apt', 'apt-get', 'dnf', 'yum', 'sqlite3',
]);

// 解释器 / 远程执行类：一律需要授权
const ALWAYS_CONFIRM = new Set([
  'sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'csh', 'tcsh',
  'python', 'python3', 'python3.14', 'node', 'nodejs', 'perl', 'ruby', 'php', 'lua',
  'ssh', 'scp', 'sftp', 'rsync', 'nc', 'ncat', 'socat', 'telnet', 'ftp',
  'dd', 'tee', 'mount', 'umount', 'fdisk', 'parted', 'lvcreate', 'vgremove', 'pvremove',
  'chmod', 'chown', 'chattr', 'chgrp', 'rm', 'rmdir', 'mkdir', 'touch', 'cp', 'mv',
  'ln', 'install', 'truncate', 'shred', 'kill', 'killall', 'pkill', 'xargs',
  'wget', 'apt-key', 'visudo', 'passwd', 'useradd', 'userdel', 'usermod',
  'groupadd', 'groupdel', 'swapoff', 'modprobe', 'rmmod', 'insmod', 'sysctl',
  'dpkg-reconfigure', 'update-alternatives', 'iptables-save', 'iptables-restore',
]);

function basename(token) {
  return String(token).replace(/^.*\//, '').replace(/^\\/, '');
}

// ---------- 顶层危险模式（整条命令原文上检测） ----------
function detectDenyWhole(raw) {
  // 去掉多余空白但保留词边界
  const s = raw.replace(/[ \t]+/g, ' ').trim();
  const lower = s.toLowerCase();

  // fork 炸弹：:(){ :|:& };:  或任意 fn(){ fn|fn& }; fn
  if (/\w+\s*\(\s*\)\s*\{[^}]*\|[^}]*&\s*;?\s*\}[^}]*\w+\s*\(\s*\)/.test(s)) return '疑似 fork 炸弹';
  if (/:\s*\(\s*\)\s*\{[^}]*:\s*\|\s*:[^}]*&\s*\}\s*;\s*:/.test(s)) return '疑似 fork 炸弹';

  if (/\brm\b[^|;\n&]*--no-preserve-root/.test(lower)) return '禁止 rm --no-preserve-root';

  if (/\bmkfs(\.\w+)?\b/.test(lower)) return '禁止格式化文件系统（mkfs）';
  if (/\b(wipefs|blkdiscard|shred)\b/.test(lower)) return '禁止擦除磁盘/文件系统';
  if (/\bdd\b[^|;\n&]*\bof=\/dev\/(sd|nvme|vd|hd|mmcblk|disk|md|dm-)/.test(lower)) return '禁止 dd 写入块设备';
  if (/(>>?|of=)\s*\/dev\/(sd|nvme|vd|hd|mmcblk|disk|md|mem|kmem|port)/.test(lower)) return '禁止写入块设备/内存设备';

  if (/(^|[;&|\n]\s*)(sudo\s+)?(shutdown|reboot|poweroff|halt|telinit\s+[06]|init\s+[06])\b/.test(lower)) return '禁止关机/重启类命令';
  if (/\bsystemctl\s+(reboot|poweroff|halt|kexec|suspend|hibernate|rescue|emergency)\b/.test(lower)) return '禁止关机/重启类命令';

  if (/\b(curl|wget)\b[^\n|;&]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b/.test(lower)) return '禁止把网络下载内容直接交给 shell 执行';
  if (/\b(curl|wget)\b[^\n|;&]*\|\s*(sudo\s+)?(python3?|perl|ruby|php|node|nodejs)\b/.test(lower)) return '禁止把网络下载内容直接交给解释器执行';

  if (/(>>?|tee\s+(-a\s+)?)\s*\/etc\/(passwd|shadow|gshadow|sudoers|group)\b/.test(s)) return '禁止改写系统账号与权限文件';
  if (/\b(chmod|chown)\b[^|;\n&]*\s-R\b[^|;\n&]*\s(\/|\/\*|\/etc|\/usr|\/bin|\/sbin|\/boot|\/lib|\/var|\/opt|\/home)(\s|;|&|\||$)/.test(lower)) return '禁止递归修改系统目录权限/属主';
  return null;
}

// ---------- 分词与解析 ----------
function tokenize(input) {
  const tokens = [];
  let cur = '';
  let inSingle = false;
  let inDouble = false;
  let i = 0;
  const pushWord = () => { if (cur.length) { tokens.push({ type: 'word', value: cur }); cur = ''; } };
  while (i < input.length) {
    const ch = input[i];
    if (inSingle) {
      if (ch === "'") inSingle = false; else cur += ch;
      i++; continue;
    }
    if (inDouble) {
      if (ch === '"') { inDouble = false; i++; continue; }
      if (ch === '\\' && i + 1 < input.length) { cur += input[i + 1]; i += 2; continue; }
      cur += ch; i++; continue;
    }
    if (ch === '\\' && i + 1 < input.length) { cur += input[i + 1]; i += 2; continue; }
    if (ch === "'") { inSingle = true; i++; continue; }
    if (ch === '"') { inDouble = true; i++; continue; }
    if (ch === '\n') { pushWord(); tokens.push({ type: 'op', value: ';' }); i++; continue; }
    const three = input.slice(i, i + 3);
    const two = input.slice(i, i + 2);
    if (three === '2>>' || three === '&>>' || three === '<<<') { pushWord(); tokens.push({ type: 'op', value: three }); i += 3; continue; }
    if (['&&', '||', '>>', '<<', '2>', '&>', '2>&'].includes(two)) { pushWord(); tokens.push({ type: 'op', value: two }); i += 2; continue; }
    if (';|&<>()'.includes(ch)) { pushWord(); tokens.push({ type: 'op', value: ch }); i++; continue; }
    if (ch === '#' && cur === '') { while (i < input.length && input[i] !== '\n') i++; continue; }
    if (/\s/.test(ch)) { pushWord(); i++; continue; }
    cur += ch;
    i++;
  }
  pushWord();
  return tokens;
}

function parseCommands(text) {
  const toks = tokenize(text);
  const cmds = [];
  const redirects = [];
  let cur = [];
  let background = false;
  const flush = () => { if (cur.length) { cmds.push(cur); cur = []; } };
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if (t.type === 'word') { cur.push(t.value); continue; }
    const op = t.value;
    if (op === '>' || op === '>>' || op === '&>' || op === '&>>' || op === '2>') {
      const target = toks[i + 1]?.type === 'word' ? toks[i + 1].value : '';
      redirects.push({ op, target });
      i++;
      continue;
    }
    if (op === '<' || op === '<<' || op === '<<<') {
      // 输入重定向：跳过目标词（heredoc 的正文另行提示授权）
      i++;
      continue;
    }
    if (op === '|' || op === '&&' || op === '||' || op === ';' || op === '(' || op === ')') { flush(); continue; }
    if (op === '&') { background = true; flush(); continue; }
    flush();
  }
  flush();
  return { cmds, redirects, background };
}

// ---------- 单条命令判定 ----------
const PREFIX_COMMANDS = new Set(['sudo', 'nohup', 'time', 'env', 'nice', 'ionice', 'stdbuf', 'timeout', 'watch', 'xargs', 'command', 'builtin', 'exec']);

function isRootTarget(token) {
  const v = String(token).replace(/^["']|["']$/g, '');
  if (v === '/' || v === '/*' || v === '~' || v === '~/' || v === '~/*' || v === '$HOME' || v === '${HOME}' || v === '$HOME/' || v === '$HOME/*') return true;
  return SYSTEM_ROOTS.some((r) => r !== '/' && (v === r || v === r + '/' || v === r + '/*'));
}

function classifySegment(words) {
  let w = words.slice();
  // 跳过前缀环境变量赋值
  while (w.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(w[0])) w.shift();

  // 跳过包装前缀（sudo / nohup / timeout / xargs 等），继续审查真正执行的命令
  let guard = 0;
  while (w.length && PREFIX_COMMANDS.has(basename(w[0])) && guard++ < 8) {
    const p = basename(w[0]); w.shift();
    if (p === 'timeout' && w.length && /^\d/.test(w[0])) w.shift();
    if (p === 'nice' && w.length && /^(\d+|-n|-)$/.test(w[0])) w.shift();
    while (w.length && w[0].startsWith('-')) {
      const flag = w[0]; w.shift();
      // 会带一个值的前缀选项
      if (['sudo', 'watch', 'xargs', 'stdbuf', 'env', 'ionice'].includes(p) && /^-(u|g|C|h|p|r|t|U|n|I|P|S|d|L|E|s|i)$/.test(flag)) w.shift();
    }
    while (w.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(w[0])) w.shift();
  }
  if (!w.length) return { level: 'confirm', reason: '仅包含前缀命令，无法确认实际动作' };

  const cmd = basename(w[0]);
  const args = w.slice(1);
  const lowerCmd = cmd.toLowerCase();

  // 显式危险命令直接拒绝
  if (lowerCmd === 'rm') {
    const flags = args.filter((a) => a.startsWith('-'));
    const recursive = flags.some((f) => /^-[a-zA-Z]*[rR]/.test(f) || f === '--recursive');
    const targets = args.filter((a) => !a.startsWith('-'));
    if (targets.some(isRootTarget)) {
      return { level: 'deny', reason: recursive ? '禁止递归删除系统或家目录' : '禁止删除系统根目录' };
    }
    return { level: 'confirm', reason: 'rm 属于删除操作' };
  }
  if (lowerCmd === 'chmod' || lowerCmd === 'chown' || lowerCmd === 'chgrp') {
    const recursive = args.some((a) => /^-[a-zA-Z]*R/.test(a) || a === '--recursive');
    const targets = args.filter((a) => !a.startsWith('-'));
    if (recursive && targets.some(isRootTarget)) return { level: 'deny', reason: '禁止递归修改系统目录权限/属主' };
    return { level: 'confirm', reason: `${cmd} 会修改权限/属主` };
  }
  if (lowerCmd === 'kill') {
    const nums = args.filter((a) => /^-?\d+$/.test(a) || /^\d+$/.test(a));
    if (nums.includes('1') || nums.includes('-1')) return { level: 'deny', reason: '禁止终止 PID 1 或全部进程' };
    return { level: 'confirm', reason: 'kill 会结束进程' };
  }

  if (ALWAYS_CONFIRM.has(lowerCmd)) {
    // 解释器仅允许 --version / -V 这类无副作用查询
    if (['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'csh', 'tcsh', 'python', 'python3', 'python3.14', 'node', 'nodejs', 'perl', 'ruby', 'php', 'lua'].includes(lowerCmd)) {
      if (args.length >= 1 && args.every((a) => /^--?([vV]|version)$/.test(a))) return { level: 'allow' };
    }
    return { level: 'confirm', reason: `${cmd} 属于改动/执行类命令` };
  }

  if (SIMPLE_READONLY.has(lowerCmd)) return { level: 'allow' };
  if (!AUDITED_READONLY.has(lowerCmd)) {
    return { level: 'confirm', reason: `未列入只读白名单的命令：${cmd || '(空)'}` };
  }

  // 审计型白名单：只读是默认，但参数可能写文件/改配置，必须逐条审查；未覆盖即需授权
  switch (lowerCmd) {
    case 'find':
      if (args.some((a) => ['-delete', '-exec', '-execdir', '-ok', '-okdir', '-fls', '-fprint', '-fprint0', '-fprintf'].includes(a))) {
        return { level: 'confirm', reason: 'find 带删除/执行参数' };
      }
      return { level: 'allow' };
    case 'sed':
      if (args.some((a) => /^-[a-zA-Z]*i/.test(a) || a === '--in-place' || /^(e|w)$/.test(a))) {
        return { level: 'confirm', reason: 'sed 带就地修改/执行/写文件参数' };
      }
      if (/\bsystem\s*\(/.test(args.join(' '))) return { level: 'confirm', reason: 'sed 参数含可疑执行指令' };
      return { level: 'allow' };
    case 'awk':
    case 'gawk':
    case 'mawk': {
      const joined = args.join(' ');
      if (/\bsystem\s*\(|\bprint[f]?\b[^}]*>|\|&|\bgetline\b/.test(joined)) {
        return { level: 'confirm', reason: 'awk 参数含执行/写文件能力' };
      }
      return { level: 'allow' };
    }
    case 'systemctl': {
      const sub = args.find((a) => !a.startsWith('-'));
      const allowSubs = new Set(['status', 'is-active', 'is-enabled', 'is-failed', 'list-units', 'list-unit-files', 'list-timers', 'list-sockets', 'list-dependencies', 'show', 'cat']);
      if (!sub) return { level: 'allow' };
      if (allowSubs.has(sub)) return { level: 'allow' };
      if (args.includes('--version')) return { level: 'allow' };
      return { level: 'confirm', reason: 'systemctl 非查询子命令会改变服务状态' };
    }
    case 'service': {
      if (args.length >= 2 && args[1] === 'status') return { level: 'allow' };
      return { level: 'confirm', reason: 'service 非 status 子命令会改变服务状态' };
    }
    case 'journalctl':
      if (args.some((a) => /^--(vacuum|rotate|flush|relinquish|setup-keys|sync)/.test(a))) {
        return { level: 'confirm', reason: 'journalctl 清理/轮转会修改日志' };
      }
      return { level: 'allow' };
    case 'docker':
    case 'podman':
    case 'nerdctl': {
      const words2 = args.filter((a) => !a.startsWith('-'));
      const sub = words2[0];
      const sub2 = words2[1];
      const readonlySubs = new Set(['ps', 'images', 'inspect', 'logs', 'version', 'info', 'port', 'top', 'history', 'search', 'diff', 'manifest']);
      if (sub && readonlySubs.has(sub)) return { level: 'allow' };
      if (sub === 'container' && ['ls', 'ps', 'inspect', 'logs', 'top', 'port'].includes(sub2)) return { level: 'allow' };
      if (sub === 'image' && ['ls', 'inspect', 'history'].includes(sub2)) return { level: 'allow' };
      if ((sub === 'network' || sub === 'volume' || sub === 'node' && sub2 === 'ls') && ['ls', 'inspect'].includes(sub2)) return { level: 'allow' };
      if (sub === 'system' && sub2 === 'df') return { level: 'allow' };
      if (sub === 'stats' && args.includes('--no-stream')) return { level: 'allow' };
      return { level: 'confirm', reason: `${cmd} 非查询子命令会改动容器/镜像` };
    }
    case 'kubectl': {
      const sub = args.find((a) => !a.startsWith('-'));
      if (sub && ['get', 'describe', 'logs', 'top', 'version', 'explain', 'api-resources', 'cluster-info'].includes(sub)) return { level: 'allow' };
      if (sub === 'config' && (args.includes('view') || args.includes('get-contexts') || args.includes('current-context'))) return { level: 'allow' };
      return { level: 'confirm', reason: 'kubectl 非查询子命令会改动集群资源' };
    }
    case 'git': {
      const sub = args.find((a) => !a.startsWith('-'));
      if (sub && ['status', 'log', 'diff', 'show', 'rev-parse', 'blame', 'describe', 'shortlog', 'ls-files', 'ls-tree', 'reflog'].includes(sub)) return { level: 'allow' };
      if (sub === 'branch') {
        const rest = args.filter((a) => a.startsWith('-'));
        const names = args.filter((a) => !a.startsWith('-'));
        // 仅列出分支：无参数或只有只读开关；出现新分支名/删除改名开关都需授权
        if (names.length === 0 && rest.every((f) => ['-a', '-r', '-v', '-vv', '--list', '--all', '--remotes', '--show-current'].includes(f))) return { level: 'allow' };
        return { level: 'confirm', reason: 'git branch 该用法会创建/删除/改名分支' };
      }
      if (sub === 'remote') {
        if (args.length === 0 || args.every((a) => a === '-v' || a === '--verbose') || args.includes('show')) return { level: 'allow' };
        return { level: 'confirm', reason: 'git remote 该用法会修改远程配置' };
      }
      if (sub === 'config' && args.some((a) => ['--get', '--get-all', '--list', '-l', '--show-origin'].includes(a))) return { level: 'allow' };
      return { level: 'confirm', reason: 'git 非只读子命令会改动仓库' };
    }
    case 'curl': {
      const writeFlags = /^(-o|-O|-d|-F|-T|-X|-K|-c|--output|--remote-name|--data|--data-raw|--data-binary|--data-urlencode|--form|--upload-file|--request|--config|--cookie-jar)$/;
      for (let i = 0; i < args.length; i++) {
        if (writeFlags.test(args[i])) {
          if (args[i] === '-X' || args[i] === '--request') {
            const m = String(args[i + 1] || '').toUpperCase();
            if (m === 'GET' || m === 'HEAD') { i++; continue; }
          }
          return { level: 'confirm', reason: 'curl 该参数会写入文件或发送数据' };
        }
      }
      return { level: 'allow' };
    }
    case 'ip':
    case 'route': {
      const mutating = new Set(['add', 'del', 'delete', 'set', 'change', 'replace', 'flush', 'append', 'prepend', 'save', 'restore', 'exec', 'up', 'down']);
      if (args.some((a) => mutating.has(a))) return { level: 'confirm', reason: `${cmd} 该子命令会修改网络配置` };
      return { level: 'allow' };
    }
    case 'date': {
      if (args.some((a) => /^-(s|f)$|^--set/.test(a)) || (args.length >= 1 && /^\d{8,}$/.test(args[0]))) {
        return { level: 'confirm', reason: 'date 该用法会修改系统时间' };
      }
      return { level: 'allow' };
    }
    case 'hostname': {
      if (args.some((a) => !a.startsWith('-'))) return { level: 'confirm', reason: 'hostname 该用法会修改主机名' };
      return { level: 'allow' };
    }
    case 'hostnamectl': {
      const sub = args.find((a) => !a.startsWith('-'));
      if (!sub || ['status', 'show'].includes(sub)) return { level: 'allow' };
      return { level: 'confirm', reason: 'hostnamectl 该用法会修改主机设置' };
    }
    case 'timedatectl': {
      const sub = args.find((a) => !a.startsWith('-'));
      if (!sub || ['status', 'show', 'list-timezones', 'timesync-status', 'show-timesync'].includes(sub)) return { level: 'allow' };
      return { level: 'confirm', reason: 'timedatectl 该用法会修改时间设置' };
    }
    case 'crontab': {
      if (args.some((a) => a === '-l')) return { level: 'allow' };
      return { level: 'confirm', reason: 'crontab 该用法会修改计划任务' };
    }
    case 'iptables':
    case 'nft':
    case 'ufw': {
      const joined = args.join(' ');
      if (lowerCmd === 'ufw' && (args[0] === 'status' || joined === '--version')) return { level: 'allow' };
      if (lowerCmd === 'iptables' && args.some((a) => ['-L', '-S'].includes(a)) && !args.some((a) => ['-F', '-A', '-I', '-D', '-P', '-N', '-X'].includes(a))) return { level: 'allow' };
      if (lowerCmd === 'iptables' && /^(-V|--version)$/.test(joined)) return { level: 'allow' };
      if (lowerCmd === 'nft' && /\blist\b/.test(joined) && !/flush|add|delete|insert|replace/.test(joined)) return { level: 'allow' };
      return { level: 'confirm', reason: `${cmd} 会修改防火墙规则` };
    }
    case 'dpkg':
    case 'rpm': {
      if (args.some((a) => ['-l', '-L', '-s', '--list', '--status', '-qa', '-qi', '-V', '--version'].includes(a)) && !args.some((a) => ['-i', '-r', '-P', '--install', '--remove'].includes(a))) {
        return { level: 'allow' };
      }
      return { level: 'confirm', reason: `${cmd} 该用法会安装/卸载软件包` };
    }
    case 'pip':
    case 'pip3':
    case 'conda': {
      const sub = args.find((a) => !a.startsWith('-'));
      if (['list', 'show', 'freeze', 'check', 'search', 'info'].includes(sub)) return { level: 'allow' };
      return { level: 'confirm', reason: `${cmd} 该用法会修改 Python 环境` };
    }
    case 'npm':
    case 'yarn':
    case 'pnpm': {
      const sub = args.find((a) => !a.startsWith('-'));
      if (['ls', 'list', 'view', 'info', 'outdated', 'audit'].includes(sub)) return { level: 'allow' };
      return { level: 'confirm', reason: `${cmd} 该用法会安装/修改依赖` };
    }
    case 'apt':
    case 'apt-get':
    case 'dnf':
    case 'yum': {
      const sub = args.find((a) => !a.startsWith('-'));
      if (['list', 'show', 'search', 'policy', 'depends', 'madison'].includes(sub)) return { level: 'allow' };
      return { level: 'confirm', reason: `${cmd} 该用法会改变软件包状态` };
    }
    case 'nmcli': {
      if (args.some((a) => /^(modify|add|delete|up|down|connect|disconnect|reload)$/.test(a))) return { level: 'confirm', reason: 'nmcli 该用法会修改网络配置' };
      return { level: 'allow' };
    }
    case 'sqlite3': {
      // sqlite3 可以执行任意 SQL（写库/删表），一律需要授权
      return { level: 'confirm', reason: 'sqlite3 可执行写库/删表等 SQL' };
    }
    case 'sort': {
      // sort -o / --output 会写文件
      if (args.some((a) => a === '--output' || /^--output=/.test(a) || /^-[a-zA-Z]*o/.test(a))) {
        return { level: 'confirm', reason: 'sort -o 会写入文件' };
      }
      return { level: 'allow' };
    }
    case 'uniq': {
      // uniq 的第二个位置参数是输出文件
      const positional = args.filter((a) => !a.startsWith('-'));
      if (positional.length >= 2) return { level: 'confirm', reason: 'uniq 第二个文件参数会被写入' };
      return { level: 'allow' };
    }
    case 'tree': {
      if (args.some((a) => a === '-o' || /^-[a-zA-Z]*o$/.test(a) || /^--output/.test(a))) {
        return { level: 'confirm', reason: 'tree -o 会写入文件' };
      }
      return { level: 'allow' };
    }
    case 'xxd': {
      // xxd -r 输入 输出：第二个位置参数是写入目标
      const positional = args.filter((a) => !a.startsWith('-'));
      if (positional.length >= 2) return { level: 'confirm', reason: 'xxd 带输出文件参数会写入文件' };
      return { level: 'allow' };
    }
    case 'ifconfig': {
      // ifconfig <网卡> <动作> 会修改网络配置；仅无参 / -a / 单网卡查询放行
      const positional = args.filter((a) => !a.startsWith('-'));
      if (positional.length >= 2) return { level: 'confirm', reason: 'ifconfig 带修改参数会改动网卡配置' };
      return { level: 'allow' };
    }
    case 'arp': {
      if (args.some((a) => ['-d', '-s', '-f', '--delete', '--set', '--file'].includes(a))) {
        return { level: 'confirm', reason: 'arp 该参数会修改 ARP 表' };
      }
      return { level: 'allow' };
    }
    case 'ethtool': {
      if (args.some((a) => /^-(s|K|G|A|C|N|L|p|r|E|f|W|w|U|X|s)$/.test(a) || /^--(change|set|flash|reset|identify|self-test|test)/.test(a))) {
        return { level: 'confirm', reason: 'ethtool 该参数会修改网卡设置' };
      }
      return { level: 'allow' };
    }
    case 'iwconfig': {
      const positional = args.filter((a) => !a.startsWith('-'));
      if (positional.length >= 2) return { level: 'confirm', reason: 'iwconfig 带参数会修改无线配置' };
      return { level: 'allow' };
    }
    case 'swapon': {
      const harmless = new Set(['-s', '--summary', '--show', '-v', '--verbose', '-h', '--help', '--bytes', '--noheadings']);
      if (args.length === 0 || args.every((a) => harmless.has(a))) return { level: 'allow' };
      return { level: 'confirm', reason: 'swapon 带参数会启用交换分区' };
    }
    case 'dpkg-query': {
      return { level: 'allow' };
    }
    default:
      return { level: 'confirm', reason: `该命令参数未经只读审查：${cmd}` };
  }
}

// 导出命令分段结果（每段为一条命令的词数组），供 explain.js 生成授权弹窗的用途说明复用。
export function parseCommandSegments(command) {
  return parseCommands(String(command ?? '')).cmds;
}

export function classifyCommand(command) {
  const raw = String(command ?? '');
  const text = raw.trim();
  if (!text) return { level: 'confirm', reasons: ['空命令'] };

  const denied = detectDenyWhole(text);
  if (denied) return { level: 'deny', reasons: [denied] };

  const reasons = [];
  // 多行、heredoc、命令替换、子 shell、控制结构：静态分级不可靠，一律降级为需授权
  if (/[\r\n]/.test(text)) reasons.push('包含多行输入/换行');
  if (/<<-?\s*\S|<<</.test(text)) reasons.push('包含 heredoc/herestring');
  if (/\$\(|`/.test(text)) reasons.push('包含命令替换/反引号');
  if (/<\(|>\(/.test(text)) reasons.push('包含进程替换');
  if (/(^|[;&|\n]\s*)(if|then|elif|else|fi|for|while|until|do|done|case|esac|select|function|eval|source)\b/.test(text)) {
    reasons.push('包含 shell 控制结构或内部命令');
  }
  if (/\b\w+\s*\(\s*\)\s*\{/.test(text)) reasons.push('包含 shell 函数定义');
  // 引号未闭合视为可疑的多行/交互输入
  if ((text.match(/(^|[^\\])'/g) || []).length % 2 === 1 || (text.match(/(^|[^\\])"/g) || []).length % 2 === 1) {
    reasons.push('引号未闭合');
  }

  // 去掉无害重定向后再分词
  const cleaned = text
    .replace(/\d*>&\d+/g, ' ')
    .replace(/\b[012]>>?\s*\/dev\/null\b/g, ' ')
    .replace(/>>?\s*\/dev\/null\b/g, ' ');

  const { cmds, redirects, background } = parseCommands(cleaned);
  if (background) reasons.push('包含后台执行 &');
  for (const r of redirects) {
    const t = r.target || '';
    const harmless = /^\/dev\/(null|stdout|stderr|tty)\b/.test(t) || /^&\d$/.test(t);
    if (!harmless) reasons.push(`重定向写入文件：${t || '(未知目标)'}`);
  }

  if (!cmds.length) {
    return { level: 'confirm', reasons: reasons.length ? reasons : ['无法识别命令结构'] };
  }

  const segs = cmds.map((words) => classifySegment(words));
  const deniedSeg = segs.find((s) => s.level === 'deny');
  if (deniedSeg) return { level: 'deny', reasons: [deniedSeg.reason || '危险命令'] };

  const confirmReasons = [
    ...reasons,
    ...segs.filter((s) => s.level !== 'allow').map((s) => s.reason || '包含非只读命令'),
  ];
  if (confirmReasons.length) return { level: 'confirm', reasons: [...new Set(confirmReasons)] };

  return { level: 'allow', reasons: ['只读查询命令'] };
}
