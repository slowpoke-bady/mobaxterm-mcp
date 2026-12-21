import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { explainCommand, explainUpload } from '../src/explain.js';

test('explainCommand：常见命令翻译成中文用途说明', () => {
  assert.match(explainCommand('systemctl restart nginx'), /重启 systemd 服务.*nginx/);
  assert.match(explainCommand('touch /tmp/p2_probe'), /创建空文件或更新文件修改时间.*\/tmp\/p2_probe/);
  assert.match(explainCommand('rm -rf /tmp/foo'), /删除目录及其内容.*\/tmp\/foo.*强制/);
  assert.match(explainCommand('kill -9 1234'), /终止进程.*1234.*KILL/);
  assert.match(explainCommand('chmod +x deploy.sh'), /修改文件权限.*\+x.*deploy\.sh/);
  assert.match(explainCommand('sed -i s/a/b/ app.conf'), /原地修改文件.*app\.conf/);
  assert.match(explainCommand('docker restart mysql'), /重启容器.*mysql/);
  assert.match(explainCommand('tar -xzf app.tar.gz'), /解压归档包.*app\.tar\.gz/);
  assert.match(explainCommand('apt-get install -y curl'), /安装软件包.*curl/);
  assert.match(explainCommand('curl -o a.zip https://example.com/a.zip'), /下载文件.*https:\/\/example\.com\/a\.zip/);
});

test('explainCommand：解释器、前缀与组合命令', () => {
  assert.match(explainCommand('nohup java -jar -Dfoo=bar smart.jar > /dev/null 2>&1 &'), /启动 Java 程序.*smart\.jar/);
  assert.match(explainCommand('python3 -c "print(1)"'), /执行一段 Python 代码/);
  assert.match(explainCommand('bash deploy.sh'), /运行 Shell 脚本.*deploy\.sh/);
  assert.match(explainCommand('sudo systemctl reload nginx'), /重新加载 systemd 服务配置.*nginx/);
  const multi = explainCommand('mkdir -p /tmp/x && cp a.txt /tmp/x/');
  assert.match(multi, /创建目录.*\/tmp\/x/);
  assert.match(multi, /复制文件.*a\.txt.*\/tmp\/x\//);
  assert.match(explainCommand('some-custom-tool --flag value'), /执行命令 some-custom-tool/);
  assert.equal(explainCommand('   '), '（空命令）');
});

test('explainUpload：说明上传目的、大小与文件内容节选', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'explain-'));
  try {
    const file = path.join(dir, 'magic.sh');
    fs.writeFileSync(file, '#!/bin/bash\n# 启动 magic 服务\nkill -9 $PID\nnohup java -jar app.jar &\n');
    const text = explainUpload(file, '/data/app/magic.sh');
    assert.match(text, /通过 SFTP 把本机文件内容写入到远程路径 \/data\/app\/magic\.sh/);
    assert.match(text, /覆盖/);
    assert.match(text, /Shell 脚本/);
    assert.match(text, /内容节选/);
    assert.match(text, /# 启动 magic 服务/);
    assert.match(text, /nohup java -jar app\.jar/);
    assert.ok(!text.includes('#!/bin/bash'), 'shebang 行不应出现在节选中');

    const dirText = explainUpload(dir, '/data/app');
    assert.match(dirText, /递归上传/);

    const missing = explainUpload(path.join(dir, 'nope.sh'), '/tmp/nope.sh');
    assert.match(missing, /不存在或无法读取/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});