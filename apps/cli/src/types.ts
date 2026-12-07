export interface ClavisCliConfig {
  baseUrl: string;
  token: string;
}

export interface SpawnChildOptions {
  deadlineMs?: number;
  stderr?: (text: string) => void;
}

export interface CliIO {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  readStdin?: () => Promise<string>;
  fetchImpl?: typeof fetch;
  configPath?: string;
  env?: NodeJS.ProcessEnv;
  sleep?: (ms: number) => Promise<void>;
  requestTimeoutMs?: number;
  spawnChild?: (
    command: string,
    args: string[],
    env: NodeJS.ProcessEnv,
    options?: SpawnChildOptions,
  ) => Promise<number>;
}

export interface ParsedFlags {
  positional: string[];
  flags: Record<string, string[]>;
  booleans: Set<string>;
  afterDash: string[];
}
