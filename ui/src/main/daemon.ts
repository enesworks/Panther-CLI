import { ChildProcess, spawn } from 'child_process';
import { randomBytes } from 'node:crypto';
import * as path from 'path';
import * as fs from 'fs';
import * as http from 'http';
import { fileURLToPath } from 'url';
import { app } from 'electron';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export class DaemonManager {
  private process: ChildProcess | null = null;
  private session: { port: number; token: string } | null = null;

  public async ensureDaemonRunning(): Promise<boolean> {
    const isDev = !app.isPackaged;
    
    let exePath = '';
    if (isDev) {
      const devCandidates = [
        path.resolve(__dirname, '../../../core/panter-core.exe'),
        path.resolve(process.cwd(), '../core/panter-core.exe'),
        path.resolve(process.cwd(), 'core/panter-core.exe'),
        path.resolve(process.cwd(), 'resources/bin/panter-core.exe'),
      ];
      for (const cand of devCandidates) {
        if (fs.existsSync(cand)) {
          exePath = cand;
          break;
        }
      }
    } else {
      const prodCandidates = [
        path.join(process.resourcesPath, 'bin', 'panter-core.exe'),
        path.join(path.dirname(process.execPath), 'resources', 'bin', 'panter-core.exe'),
        path.join(path.dirname(process.execPath), 'bin', 'panter-core.exe'),
        path.join(process.resourcesPath, 'panter-core.exe'),
      ];
      for (const cand of prodCandidates) {
        if (fs.existsSync(cand)) {
          exePath = cand;
          break;
        }
      }
    }

    if (!exePath || !fs.existsSync(exePath)) {
      console.error('[Daemon] panter-core.exe not found. Searched paths.');
      return false;
    }

    const exeDir = path.dirname(exePath);

    console.log('[Daemon] Starting panter-core at:', exePath);

    if (this.process) return !!this.session;
    const secret = randomBytes(32);
    const child = spawn(exePath, ['-port=0', '-parent-pid=' + process.pid], {
      cwd: exeDir,
      stdio: ['pipe', 'pipe', 'ignore'],
      windowsHide: true,
    });
    this.process = child;

    // Only trust the port announced by this child after it has bound its listener.
    return new Promise((resolve) => {
      const timer = setTimeout(fail, 10000);
      function fail() {
        clearTimeout(timer);
        child.kill();
        resolve(false);
      }
      child.once('error', fail);
      child.stdin.once('error', fail);
      child.once('close', () => {
        clearTimeout(timer);
        if (this.process === child) {
          this.session = null;
          this.process = null;
        }
        resolve(false);
      });
      let line = '';
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', (chunk: string) => {
        line += chunk;
        if (line.length > 6) return fail();
        if (!line.endsWith('\n')) return;
        const port = Number(line.trim());
        if (!Number.isInteger(port) || port < 1 || port > 65535) return fail();
        clearTimeout(timer);
        this.session = { port, token: secret.toString('hex') };
        resolve(true);
      });
      child.stdin.end(secret);
    });
  }

  public request(endpoint: string, method = 'GET', body?: unknown): Promise<unknown> {
    const session = this.session;
    if (!session) return Promise.resolve({ success: false, error: 'Core unavailable' });
    return new Promise((resolve) => {
      const fail = () => resolve({ success: false, error: 'Core request failed' });
      const req = http.request({
        hostname: '127.0.0.1',
        port: session.port,
        path: endpoint,
        method,
        headers: {
          Authorization: 'Bearer ' + session.token,
          ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        },
        timeout: endpoint === '/v1/shutdown' ? 1500 : 10000,
      }, (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => { body += chunk; });
        res.on('error', fail);
        res.on('end', () => {
          try { resolve(JSON.parse(body)); } catch { fail(); }
        });
      });
      req.on('error', fail);
      req.on('timeout', () => req.destroy(new Error('Timeout')));
      req.end(body === undefined ? undefined : JSON.stringify(body));
    });
  }

  public async stopDaemon(): Promise<void> {
    const child = this.process;
    if (!child) return;
    await this.request('/v1/shutdown', 'POST');
    this.session = null;
    await new Promise((resolve) => setTimeout(resolve, 200));
    if (child.exitCode === null) child.kill();
  }
}
