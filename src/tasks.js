// 远程后台任务：nohup 启动，输出重定向到远端 ~/.mobaxterm-mcp-tasks/<taskId>.{pid,out,err}
// MCP 服务重启不影响已在远端运行的任务；taskId 由服务端生成，用 ssh_task 工具查询 / 取输出 / 终止。
import crypto from 'node:crypto';

export const REMOTE_TASK_DIR = '$HOME/.mobaxterm-mcp-tasks';

export function newTaskId() {
  return `t${Date.now().toString(36)}${crypto.randomBytes(3).toString('hex')}`;
}

// POSIX shell 单引号转义（保证命令文本不会逃逸出引号）
export function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

function taskFiles(taskId) {
  const dir = REMOTE_TASK_DIR;
  return {
    pid: `${dir}/${taskId}.pid`,
    out: `${dir}/${taskId}.out`,
    err: `${dir}/${taskId}.err`,
  };
}

// 启动后台任务：先同步建目录，再后台运行并记录 pid，随后立即回显任务信息（通道随即关闭）
// 注意：不能写成 (mkdir && nohup ... & echo $!)——& 会让 mkdir 与 echo 并发，产生竞态
export function buildStartCommand(taskId, command) {
  const { pid, out, err } = taskFiles(taskId);
  return `mkdir -p ${REMOTE_TASK_DIR}; nohup sh -c ${shellQuote(command)} >${out} 2>${err} & echo $! >${pid} && echo TASKID=${taskId} PID=$(cat ${pid})`;
}

export function buildStatusCommand(taskId) {
  const { pid, out, err } = taskFiles(taskId);
  return [
    `if [ ! -f ${pid} ]; then echo STATUS=notfound;`,
    `else P=$(cat ${pid}); if kill -0 $P 2>/dev/null; then echo STATUS=running; else echo STATUS=finished; fi; ps -p $P -o etime=,stat= 2>/dev/null | head -1; fi;`,
    `echo OUTBYTES=$(wc -c < ${out} 2>/dev/null || echo 0); echo ERRBYTES=$(wc -c < ${err} 2>/dev/null || echo 0)`,
  ].join(' ');
}

// stream: 'out'（stdout+stderr 分开存，这里默认取 out）；从尾部截取 maxBytes
export function buildOutputCommand(taskId, maxBytes = 32768, stream = 'out') {
  const { out, err } = taskFiles(taskId);
  const file = stream === 'err' ? err : out;
  const n = Math.max(1, Math.min(10 * 1024 * 1024, Number(maxBytes) || 32768));
  return `if [ ! -f ${file} ]; then echo TASKFILE=missing; else tail -c ${n} ${file}; fi`;
}

export function buildKillCommand(taskId) {
  const { pid } = taskFiles(taskId);
  return `P=$(cat ${pid} 2>/dev/null); if [ -n "$P" ]; then kill $P 2>/dev/null; sleep 0.3; if kill -0 $P 2>/dev/null; then kill -9 $P 2>/dev/null; echo KILLED=force; else echo KILLED=ok; fi; else echo KILLED=notfound; fi`;
}

export function buildListCommand() {
  const dir = REMOTE_TASK_DIR;
  return `for f in ${dir}/*.pid; do [ -e "$f" ] || continue; T=$(basename "$f" .pid); P=$(cat "$f" 2>/dev/null); if [ -n "$P" ] && kill -0 $P 2>/dev/null; then S=running; else S=finished; fi; O=$(wc -c < ${dir}/$T.out 2>/dev/null || echo 0); echo "$T $S $O"; done; true`;
}

// 解析 status 输出为结构化结果
export function parseStatus(stdout) {
  const kv = {};
  let statLine = '';
  for (const line of String(stdout).split(/\r?\n/)) {
    const eq = line.match(/^([A-Za-z]+)=(.*)$/);
    if (eq) { kv[eq[1]] = eq[2]; continue; }
    if (line.trim()) statLine = line.trim();
  }
  const [etime = '', stat = ''] = statLine.split(/\s+/);
  const statusMap = { running: '运行中', finished: '已结束', notfound: '任务不存在' };
  return {
    状态: statusMap[kv.STATUS] || kv.STATUS || '未知',
    运行时长: etime || null,
    进程状态: stat || null,
    输出字节: Number(kv.OUTBYTES) || 0,
    错误字节: Number(kv.ERRBYTES) || 0,
  };
}

export function parseList(stdout) {
  return String(stdout).split(/\r?\n/).filter(Boolean).map((line) => {
    const [taskId, status, outBytes] = line.trim().split(/\s+/);
    return {
      任务Id: taskId,
      状态: status === 'running' ? '运行中' : '已结束',
      输出字节: Number(outBytes) || 0,
    };
  }).filter((x) => /^t[0-9a-z]+/.test(x.任务Id));
}

export function parseKill(stdout) {
  const m = String(stdout).match(/KILLED=(\w+)/);
  return { 已终止: m ? m[1] : 'unknown' };
}
