/**
 * Public barrel for Clavis deployment helpers.
 * Preserves 100% backward compatibility for `scripts/deploy.test.mjs` and callers.
 */
export { parseJsonc, stripJsonc } from './lib/jsonc.mjs';
export {
  fetchActiveCloudflareZones,
  fetchEmailDestinations,
  parseActiveZonesResponse,
  parseEmailDestinationsResponse,
  registerEmailDestination,
} from './lib/cloudflare-api.mjs';
export {
  deriveMailDomainFromCustomDomain,
  isWorkersDevHost,
  resolveEffectiveDeployMailDomain,
  suggestSubdomainPrefixForZone,
  validateDeployDomain,
} from './deploy/domain.mjs';
export { formatDeployHelp, parseDeployArgs } from './deploy/args.mjs';
export {
  CLOUDFLARE_R2_DASHBOARD_URL,
  buildEphemeralWranglerConfig,
  formatR2ActivationGuide,
  isR2NotEnabledError,
  parseAccountsFromWhoami,
  parseR2BucketNames,
  parseWorkersDevUrl,
} from './deploy/wrangler-config.mjs';
export {
  REQUIRED_SECRET_NAMES,
  buildGitHubMaskLines,
  computeMissingSecrets,
  generateInitialAdminPassword,
  generateRandomSecret,
  generateVapidKeyPair,
  isGitHubActions,
  isWorkersCi,
  parseSecretNames,
  resolveBootstrapAdminEmail,
  resolveExistingSecretNames,
  resolveNotifyDestinationPlan,
} from './deploy/secrets-plan.mjs';
export {
  formatGitHubStepSummary,
  formatHandoverFailureRecovery,
} from './deploy/format.mjs';
