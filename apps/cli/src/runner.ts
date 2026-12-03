import { spawn } from 'node:child_process';
import type { SpawnChildOptions } from './types';

export function defaultSpawnChild(
  command: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  options: SpawnChildOptions = {},
): Promise<number> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      stdio: 'inherit',
      env,
    });
    let expired = false;
    let ttlTimer: ReturnType<typeof setTimeout> | null = null;
    let killTimer: ReturnType<typeof setTimeout> | null = null;

    const cleanup = () => {
      if (ttlTimer) {
        clearTimeout(ttlTimer);
        ttlTimer = null;
      }
      if (killTimer) {
        clearTimeout(killTimer);
        killTimer = null;
      }
      process.off('SIGINT', onSigInt);
      process.off('SIGTERM', onSigTerm);
    };

    const onSigInt = () => {
      child.kill('SIGINT');
    };
    const onSigTerm = () => {
      child.kill('SIGTERM');
    };
    process.on('SIGINT', onSigInt);
    process.on('SIGTERM', onSigTerm);

    // H7: Enforce JIT lease TTL deadline by terminating child on expiry (SIGTERM -> SIGKILL grace)
    if (typeof options.deadlineMs === 'number' && Number.isFinite(options.deadlineMs)) {
      const remainingMs = Math.max(1, options.deadlineMs - Date.now());
      ttlTimer = setTimeout(() => {
        expired = true;
        options.stderr?.('[clavis] JIT lease TTL expired; terminating child process\n');
        child.kill('SIGTERM');
        killTimer = setTimeout(() => {
          child.kill('SIGKILL');
        }, 5000);
        killTimer.unref?.();
      }, remainingMs);
      ttlTimer.unref?.();
    }

    child.on('error', (err) => {
      cleanup();
      reject(err);
    });
    child.on('exit', (code, signal) => {
      cleanup();
      if (expired) {
        resolve(124);
      } else if (typeof code === 'number') {
        resolve(code);
      } else {
        resolve(signal ? 128 : 1);
      }
    });
  });
}
