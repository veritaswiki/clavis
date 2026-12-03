import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

export {
  buildVarlockAgentSnippet,
  deriveEnvVarName,
  renderVarlockSchema,
  selectExportableVarlockCredentials,
  type RenderVarlockSchemaOptions,
  type VarlockSchemaServiceInput,
} from '@clavis/shared/gateway/varlock-schema';

export function writeVarlockSchemaFile(outPath: string, content: string): void {
  const dir = dirname(outPath);
  if (dir && dir !== '.') {
    mkdirSync(dir, { recursive: true });
  }
  writeFileSync(outPath, content, 'utf8');
}
