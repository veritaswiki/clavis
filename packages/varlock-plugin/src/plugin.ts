import { parseTtl, plugin, resolveCacheTtl } from 'varlock/plugin-lib';
import { registerClavisPlugin } from './register';

registerClavisPlugin({ plugin, parseTtl, resolveCacheTtl });
