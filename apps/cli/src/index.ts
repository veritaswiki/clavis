import { CLAVIS_VERSION } from '@clavis/shared/types';

export const CLI_VERSION = CLAVIS_VERSION;
export { parseArgs } from './args';
export { runCli, validateLeaseForChildEnv } from './commands';
export {
  defaultConfigPath,
  loadCliConfig,
  normalizeBaseUrl,
  saveCliConfig,
  validateCliToken,
} from './config';
export {
  deriveEnvVarName,
  renderVarlockSchema,
  writeVarlockSchemaFile,
  type RenderVarlockSchemaOptions,
  type VarlockSchemaServiceInput,
} from './varlock-schema';
export type { ClavisCliConfig, CliIO, ParsedFlags, SpawnChildOptions } from './types';
