/**
 * Environment variable loading and credential validation.
 *
 * Local mode: loads ./.env via dotenv.
 * NPX mode: fills gaps from ~/.shannon/config.toml (no .env).
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import dotenv from 'dotenv';
import { resolveConfig } from './config/resolver.js';
import { getMode } from './mode.js';
import {
  ANTHROPIC_BEARER_TOKEN_ENV,
  acceptsGenericKey,
  CURATED_PROVIDERS,
  type CuratedProviderId,
  configuredModelRoles,
  exploitModelConfigured,
  GENERIC_API_KEY_ENV,
  isCuratedProvider,
  MODEL_ROLE_ENV,
  modelPairConflict,
  PROVIDER_API_KEY_ENV,
  PROVIDER_CREDENTIAL_HINT,
  PROVIDER_EXTRA_ENV,
  resolveModelSpec,
} from './model-spec.js';
import { AGENT_TIMEOUT_ENV, MAX_CONCURRENCY_ENV } from './run-limits.js';

/**
 * Variables forwarded to every worker container regardless of provider. Each is
 * forwarded only when set, so an unused one never appears in the container.
 */
const COMMON_FORWARD_VARS = [
  'SHANNON_AI_MODEL',
  MODEL_ROLE_ENV.exploit,
  'SHANNON_AI_BASE_URL',
  // Opt-in debug flag: when set, the worker persists a bounded, sanitized snippet of a failed
  // provider turn's raw error message to error.log. Off by default; provider prose stays out of
  // durable state unless an operator deliberately enables it for a diagnosis.
  'SHANNON_DEBUG_PROVIDER_ERRORS',
  MAX_CONCURRENCY_ENV,
  AGENT_TIMEOUT_ENV,
] as const;

/**
 * Credential variables for one provider. Only the selected provider's entries are
 * forwarded, so a key for an unused provider never enters the scan container. An
 * uncurated provider has none — it relies on SHANNON_AI_API_KEY.
 */
function providerForwardVars(providerId: string): readonly string[] {
  if (!isCuratedProvider(providerId)) return [];
  // The bearer token stays on the host when a credential that outranks it is set.
  const [bearer, ...outranking] = [...PROVIDER_API_KEY_ENV[providerId]].reverse();
  // The generic key outranks it only while one model runs everything, as in the worker.
  if (!exploitModelConfigured()) outranking.push(GENERIC_API_KEY_ENV);
  const skipBearer = bearer === ANTHROPIC_BEARER_TOKEN_ENV && outranking.some((name) => Boolean(process.env[name]));
  const keyVars = PROVIDER_API_KEY_ENV[providerId].filter((name) => !skipBearer || name !== bearer);
  return [...keyVars, ...PROVIDER_EXTRA_ENV[providerId]];
}

/** The providers this run uses, scan model first. Empty when a model spec does not parse. */
function selectedProviders(): readonly string[] {
  const specs = configuredModelRoles().map((role) => resolveModelSpec(role));
  return [...new Set(specs.flatMap((spec) => (typeof spec === 'string' ? [] : [spec.providerId])))];
}

/** Parse a user-facing boolean env var: `1`/`true` (any case) true, `0`/`false`/empty false, else the default. */
export function envBool(name: string, defaultValue: boolean): boolean {
  const raw = process.env[name]?.trim().toLowerCase();
  if (raw === undefined || raw === '') return defaultValue;
  if (raw === '1' || raw === 'true') return true;
  if (raw === '0' || raw === 'false') return false;
  return defaultValue;
}

const USE_PI_AUTH_ENV = 'SHANNON_USE_PI_AUTH';

/** Where the host's auth.json is mounted: pi's standard location (worker HOME is /tmp), read natively. */
export const PI_AUTH_CONTAINER_PATH = '/tmp/.pi/agent/auth.json';

/** Host path to pi's credential file. */
export function resolveHostPiAuthPath(): string {
  return path.join(os.homedir(), '.pi', 'agent', 'auth.json');
}

export function piAuthFlagEnabled(): boolean {
  return envBool(USE_PI_AUTH_ENV, false);
}

/** Opted into pi auth via the flag, and the auth file exists to mount. */
export function shouldUsePiAuth(): boolean {
  return piAuthFlagEnabled() && fs.existsSync(resolveHostPiAuthPath());
}

/**
 * Load credentials into process.env.
 * Local mode: loads ./.env via dotenv.
 * NPX mode: fills gaps from ~/.shannon/config.toml.
 * Exported env vars always take precedence in both modes.
 */
export function loadEnv(): void {
  if (getMode() === 'local') {
    dotenv.config({ path: '.env', quiet: true });
  } else {
    resolveConfig();
  }
}

/**
 * Build `-e` flags for docker run. Forwards the common vars plus only the
 * selected providers' credentials, passed by name (`-e KEY`) so secret values
 * stay out of the `docker run` argv; docker inherits them from this process's env.
 */
export function buildEnvFlags(): string[] {
  const flags: string[] = ['-e', 'TEMPORAL_ADDRESS=shannon-temporal:7233'];

  const providers = selectedProviders();
  const providerVars = providers.flatMap(providerForwardVars);
  // With two providers the generic key is forwarded only for the one that reads it.
  const usesGenericKey = providers.length < 2 || providers.some((id) => acceptsGenericKey(id, providers));
  const genericVars = usesGenericKey ? [GENERIC_API_KEY_ENV] : [];

  for (const key of [...COMMON_FORWARD_VARS, ...genericVars, ...providerVars]) {
    if (process.env[key]) {
      flags.push('-e', key);
    }
  }

  return flags;
}

interface CredentialValidation {
  valid: boolean;
  error?: string;
}

/**
 * Whether the shell environment already carries a usable credential — the host's
 * pi login, or a credential for every selected provider. Reads process.env only.
 */
export function hasExportedCredentials(): boolean {
  if (shouldUsePiAuth()) return true;
  const specs = configuredModelRoles().map((role) => resolveModelSpec(role));
  return specs.every((spec) => typeof spec !== 'string' && hasCredential(spec.providerId));
}

/** Whether a curated provider has its own named credential set (API key plus any extra var). */
function hasNamedCredential(providerId: CuratedProviderId): boolean {
  const apiKeys = PROVIDER_API_KEY_ENV[providerId];
  if (!apiKeys.some((name) => Boolean(process.env[name]))) return false;
  return PROVIDER_EXTRA_ENV[providerId].every((name) => Boolean(process.env[name]));
}

/** Whether a selected provider has a credential: its own, or the generic key where it may use one. */
function hasCredential(providerId: string): boolean {
  if (isCuratedProvider(providerId) && hasNamedCredential(providerId)) return true;
  return acceptsGenericKey(providerId, selectedProviders()) && Boolean(process.env[GENERIC_API_KEY_ENV]);
}

/** Curated providers with a named credential. The generic key is neutral, so it never counts toward ambiguity. */
function configuredProviders(): CuratedProviderId[] {
  return CURATED_PROVIDERS.filter((providerId) => hasNamedCredential(providerId));
}

/** Whether a model was set by the user, rather than falling back to the default. */
function modelExplicitlySelected(): boolean {
  return Boolean(process.env.SHANNON_AI_MODEL?.trim()) || exploitModelConfigured();
}

/**
 * Explain why the selected provider has no usable credential. With no model chosen
 * the provider is only the default (anthropic), so the real state is "nothing
 * configured" — or, if another provider's key is set, an unselected model.
 */
function describeMissingCredential(providerId: string): string {
  if (modelExplicitlySelected()) {
    const requirement = isCuratedProvider(providerId) ? PROVIDER_CREDENTIAL_HINT[providerId] : GENERIC_API_KEY_ENV;
    const hint =
      getMode() === 'local'
        ? `Set ${requirement} in .env or export it.`
        : `Export the variables or run 'npx @keygraph/shannon setup'.`;
    return `No credentials found for provider "${providerId}". ${hint}`;
  }

  const [provider] = configuredProviders();
  if (provider) {
    return `A credential for "${provider}" is set, but no model is selected. Set SHANNON_AI_MODEL=${provider}:<model-id> to use it.`;
  }

  const hint =
    getMode() === 'local'
      ? 'Set a provider API key in .env (for example ANTHROPIC_API_KEY).'
      : "Run 'npx @keygraph/shannon setup' to get started.";
  return `No credentials configured. ${hint}`;
}

/**
 * Validate that each model selection parses and its provider has a credential.
 * Runs before any Docker work so mistakes fail immediately.
 */
export function validateCredentials(): CredentialValidation {
  // 1. Model selections must parse into a provider and model id
  const spec = resolveModelSpec();
  if (typeof spec === 'string') {
    return { valid: false, error: spec };
  }
  const exploitSpec = resolveModelSpec('exploit');
  if (typeof exploitSpec === 'string') {
    return { valid: false, error: exploitSpec };
  }
  if (exploitModelConfigured()) {
    const conflict = modelPairConflict(spec, exploitSpec, piAuthFlagEnabled());
    if (conflict !== undefined) return { valid: false, error: conflict };
  }

  // Pi-auth: skip the API-key checks, but the host auth file must exist to mount.
  if (piAuthFlagEnabled()) {
    const authPath = resolveHostPiAuthPath();
    if (!fs.existsSync(authPath)) {
      return {
        valid: false,
        error: `${USE_PI_AUTH_ENV} is set but no pi credentials were found at ${authPath}. Authenticate with pi first.`,
      };
    }
    return { valid: true };
  }

  // 2. Every selected provider must have a credential
  const selected = selectedProviders();
  const uncredentialed = selected.find((providerId) => !hasCredential(providerId));
  if (uncredentialed !== undefined) {
    return { valid: false, error: describeMissingCredential(uncredentialed) };
  }

  // 3. Only selected providers may be configured. Several complete credentials make
  //    the scan's provider depend on the model settings alone, which is too easy to
  //    misread as "both are in play" and too easy to redirect by editing one line.
  const configured = configuredProviders();
  if (configured.length > 1 && configured.some((id) => !selected.includes(id))) {
    const setKeys = (id: CuratedProviderId): string[] =>
      PROVIDER_API_KEY_ENV[id].filter((name) => Boolean(process.env[name]));
    const list = configured.map((id) => `${id} (${setKeys(id).join(', ')})`).join(' and ');
    const others = configured.filter((id) => !selected.includes(id));
    const extraVars = others.flatMap(setKeys);

    const dropHint =
      getMode() === 'local'
        ? 'remove them from .env or unset them in your shell:'
        : "unset them in your shell, or reconfigure with 'npx @keygraph/shannon setup':";

    const lines = [`Credentials for more than one provider are set: ${list}.`];
    if (extraVars.length > 0) {
      const selection = exploitModelConfigured()
        ? `Shannon uses only the providers named by SHANNON_AI_MODEL ("${spec.providerId}:...") and SHANNON_AI_EXPLOIT_MODEL ("${exploitSpec.providerId}:...").`
        : `Shannon runs one provider per scan, selected by SHANNON_AI_MODEL ("${spec.providerId}:...").`;
      lines.push(
        selection,
        `Keep ${selected.join(' and ')} and drop the rest — ${dropHint}`,
        `  unset ${extraVars.join(' ')}`,
      );
    }
    return { valid: false, error: lines.join('\n') };
  }

  return { valid: true };
}
