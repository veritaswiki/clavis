/**
 * Pure async concurrency utilities shared across clients.
 */

export type KeyedAsyncQueue<K = string> = <T>(key: K, task: () => Promise<T>) => Promise<T>;

/**
 * Creates a per-key serialized async queue so overlapping tasks for the same
 * key execute strictly in FIFO order while independent keys run concurrently.
 * A rejection in one task never blocks subsequent tasks queued for the same key.
 */
export function createKeyedAsyncQueue<K = string>(): KeyedAsyncQueue<K> {
  const queues = new Map<K, Promise<unknown>>();
  return async <T>(key: K, task: () => Promise<T>): Promise<T> => {
    const previous = queues.get(key) ?? Promise.resolve();
    const next = previous.catch(() => undefined).then(task);
    queues.set(key, next);
    try {
      return await next;
    } finally {
      if (queues.get(key) === next) {
        queues.delete(key);
      }
    }
  };
}
