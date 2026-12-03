#!/usr/bin/env node
import { errorMessage } from '@clavis/shared/format';
import { runCli } from './index.js';

runCli(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error) => {
    process.stderr.write(`Fatal: ${errorMessage(error, String(error))}\n`);
    process.exitCode = 1;
  });
