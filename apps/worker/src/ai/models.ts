// Copyright (C) 2026 Keygraph, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License version 3
// as published by the Free Software Foundation.

/**
 * Model selection and resolution for the pi harness.
 *
 * One model runs the entire workflow by default. Users name it with a single setting:
 *
 *   SHANNON_AI_MODEL=<provider>:<model-id>
 *
 * SHANNON_AI_EXPLOIT_MODEL, in the same form, optionally hands the exploitation agents to a
 * second model. Each role resolves its own runtime holding only its own credential, so one
 * provider's key or endpoint never reaches the other.
 *
 * The provider half decides the endpoint, the credential, and the API dialect;
 * the model half is passed to pi's registry as-is. The separator is a colon
 * because model IDs routinely contain slashes, and it is the *first* colon that
 * splits, because Bedrock model IDs contain colons of their own
 * (`amazon-bedrock:us.anthropic.claude-opus-4-5-20251101-v1:0`).
 *
 * Resolution returns a pi `Model` plus the `ModelRuntime` that owns its auth,
 * built over an in-memory credential store primed from the environment.
 *
 * The catalogue is refreshed over the network at scan start, so a newly released model
 * on a catalogue provider resolves on its own. A model the catalogue does not carry, such
 * as a router model under its own id, or a self-hosted server, is described in a
 * pi `models.json` (the CLI's `--models-config`), which merges over the catalogue. The
 * credential store below outranks any `apiKey` that file carries, so it describes the
 * model while the environment still supplies the secret.
 *
 * The CLI cannot import this module (it ships as a separate bundle), so
 * `apps/cli/src/model-spec.ts` mirrors the parse rule and the provider/credential
 * tables by hand for its own `status` rendering and setup wizard. The two copies
 * have no shared compile-time link: a provider added or renamed on one side and
 * not the other does not fail to build, it just makes the CLI's guidance or
 * guard rails disagree with what the worker actually accepts at runtime.
 */

import { existsSync } from 'node:fs';
import path from 'node:path';
import type { Api, Credential, CredentialInfo, CredentialStore, Model } from '@earendil-works/pi-ai';
import { getAgentDir, ModelRuntime } from '@earendil-works/pi-coding-agent';
import { MODELS_CONFIG_PATH } from '../paths.js';

/**
 * Providers Shannon curates with their own credential variables, config sections,
 * and setup flows. Each is a pi-ai provider id; any other pi provider is still
 * reachable through the generic credential path below.
 *
 * Kept identical to the CLI's own copy of this list (`apps/cli/src/model-spec.ts`),
 * which the CLI uses to decide whether "only one provider is configured" and to
 * gate its "Other provider" setup option. A curated provider missing from one
 * copy is silently treated as generic on that side.
 */
export const CURATED_PROVIDERS = ['anthropic', 'openai', 'xai', 'amazon-bedrock'] as const;

export type CuratedProviderId = (typeof CURATED_PROVIDERS)[number];

function isCuratedProvider(value: string): value is CuratedProviderId {
  return (CURATED_PROVIDERS as readonly string[]).includes(value);
}

/** Generic API key, honored for any provider Shannon does not curate. */
export const GENERIC_API_KEY_ENV = 'SHANNON_AI_API_KEY';

/**
 * Env vars carrying each curated provider's API key, in precedence order. Shannon
 * does not invent credential names — these are the variables each provider's own
 * tooling uses. Bedrock pairs its bearer token with AWS_REGION, which is provider
 * config rather than a credential.
 *
 * Mirrored by the CLI's own table of the same name, used there to decide which
 * env vars to forward into the worker container. A variable added here without
 * its CLI counterpart never reaches the container: the worker looks for a
 * credential the CLI never forwarded, and preflight reports it as absent.
 */
export const PROVIDER_API_KEY_ENV: Readonly<Record<CuratedProviderId, readonly string[]>> = {
  anthropic: ['ANTHROPIC_API_KEY', 'CLAUDE_CODE_OAUTH_TOKEN'],
  openai: ['OPENAI_API_KEY'],
  xai: ['XAI_API_KEY'],
  'amazon-bedrock': ['AWS_BEARER_TOKEN_BEDROCK'],
};

/**
 * Which part of the workflow a model serves: `exploit` is the exploitation agents and their `task`
 * child sessions, `scan` is everything else.
 */
export type ModelRole = 'scan' | 'exploit';

/** The variable naming each role's model. Mirrored by `apps/cli/src/model-spec.ts`. */
export const MODEL_ROLE_ENV: Readonly<Record<ModelRole, string>> = {
  scan: 'SHANNON_AI_MODEL',
  exploit: 'SHANNON_AI_EXPLOIT_MODEL',
};

/**
 * Anthropic bearer token, such as the short-lived one an `ant` login issues. Kept out of
 * PROVIDER_API_KEY_ENV because pi treats an OAuth-shaped API key as a Claude Code login; pi reads
 * this variable itself and sends it as a plain Authorization header.
 */
export const ANTHROPIC_BEARER_TOKEN_ENV = 'ANTHROPIC_AUTH_TOKEN';

/**
 * Whether Anthropic runs on the bearer token. An API key or Claude Code token takes precedence, and
 * so does the generic key while one model runs everything. With two models the generic key may
 * belong to the other provider, so it does not displace the token.
 */
export function usesAnthropicBearerToken(): boolean {
  if (!exploitModelConfigured() && process.env[GENERIC_API_KEY_ENV]) return false;
  if (PROVIDER_API_KEY_ENV.anthropic.some((name) => Boolean(process.env[name]))) return false;
  return Boolean(process.env[ANTHROPIC_BEARER_TOKEN_ENV]);
}

/** Model used when SHANNON_AI_MODEL is unset. */
export const DEFAULT_MODEL_SPEC = 'anthropic:claude-sonnet-4-6';

/** Browsable pi model catalogue — the source of valid `<provider>:<model-id>` ids. */
export const PI_CATALOG_URL = 'https://pi.dev/models';

export interface ModelSpec {
  providerId: string;
  modelId: string;
}

/**
 * Parse a `<provider>:<model-id>` spec. Splits on the first colon only, so colons
 * inside a model ID survive. The provider id is passed through as given — pi's
 * registry validates it later — so this throws only on a malformed spec.
 */
export function parseModelSpec(spec: string, envName: string = MODEL_ROLE_ENV.scan): ModelSpec {
  const trimmed = spec.trim();
  const separator = trimmed.indexOf(':');
  if (separator === -1) {
    throw new Error(`${envName} must be "<provider>:<model-id>", got "${trimmed}". Example: ${DEFAULT_MODEL_SPEC}`);
  }

  const providerId = trimmed.slice(0, separator).trim();
  const modelId = trimmed.slice(separator + 1).trim();

  if (!providerId || !modelId) {
    throw new Error(`${envName} must be "<provider>:<model-id>", got "${trimmed}". Example: ${DEFAULT_MODEL_SPEC}`);
  }

  return { providerId, modelId };
}

/** Whether SHANNON_AI_EXPLOIT_MODEL gives the exploitation agents a model setting of their own. */
export function exploitModelConfigured(): boolean {
  return Boolean(process.env[MODEL_ROLE_ENV.exploit]?.trim());
}

/** The roles with a model setting of their own, in the order they are checked and displayed. */
export function configuredModelRoles(): readonly ModelRole[] {
  return exploitModelConfigured() ? ['scan', 'exploit'] : ['scan'];
}

/** Resolve a role's model. `exploit` shares the scan model unless it is configured separately. */
export function resolveModelSpec(role: ModelRole = 'scan'): ModelSpec {
  if (role === 'exploit' && exploitModelConfigured()) {
    return parseModelSpec(process.env[MODEL_ROLE_ENV.exploit] ?? '', MODEL_ROLE_ENV.exploit);
  }
  return parseModelSpec(process.env.SHANNON_AI_MODEL || DEFAULT_MODEL_SPEC);
}

/**
 * Why the two configured models cannot be told apart by their credentials, or undefined when they
 * can. Mirrors the check of the same name in `apps/cli/src/model-spec.ts`, which runs before launch.
 */
export function modelPairConflict(usesPiAuth: boolean): string | undefined {
  if (!exploitModelConfigured()) return undefined;
  const scan = resolveModelSpec('scan');
  const exploit = resolveModelSpec('exploit');

  if (scan.providerId === exploit.providerId) {
    if (!process.env.SHANNON_AI_BASE_URL) return undefined;
    return (
      `SHANNON_AI_BASE_URL applies to SHANNON_AI_MODEL only, but both models use provider "${scan.providerId}", ` +
      'so one credential would be sent to two endpoints. Define the gateway as its own provider with --models-config.'
    );
  }

  const bothGeneric = !isCuratedProvider(scan.providerId) && !isCuratedProvider(exploit.providerId);
  if (bothGeneric && !usesPiAuth) {
    return (
      `SHANNON_AI_MODEL ("${scan.providerId}") and SHANNON_AI_EXPLOIT_MODEL ("${exploit.providerId}") would both ` +
      `read their key from ${GENERIC_API_KEY_ENV}, which can only belong to one of them.`
    );
  }
  return undefined;
}

export interface ProviderCredentials {
  /** Endpoint override for the scan model, applied whatever the provider (proxies, gateways). */
  baseUrl?: string;
  /** Runtime API key primed into the ModelRuntime's credential store. */
  apiKey?: string;
  /** The provider authenticates with a bearer token pi reads from the environment. */
  bearerToken?: true;
}

/**
 * Whether a role's model may fall back to the generic SHANNON_AI_API_KEY. Bedrock never does — it
 * authenticates through its AWS_ variables, which pi reads directly. When the two roles use
 * different providers, the generic key belongs to the one that has no variable of its own.
 */
function acceptsGenericKey(providerId: string): boolean {
  if (providerId === 'amazon-bedrock') return false;
  const providersDiffer = resolveModelSpec('scan').providerId !== resolveModelSpec('exploit').providerId;
  return !providersDiffer || !isCuratedProvider(providerId);
}

/**
 * Collect the API key and optional endpoint override for a role's model. A curated provider's own
 * variables win, then the generic key where it applies. The endpoint override is the scan model's
 * alone: a separately configured exploit model takes its endpoint from the model registry.
 */
export function resolveModelCredentials(role: ModelRole = 'scan'): ProviderCredentials {
  const { providerId } = resolveModelSpec(role);
  const credentials: ProviderCredentials = {};

  const namedVars = isCuratedProvider(providerId) ? PROVIDER_API_KEY_ENV[providerId] : [];
  for (const name of namedVars) {
    const value = process.env[name];
    if (value) {
      credentials.apiKey = value;
      break;
    }
  }
  if (providerId === 'anthropic' && usesAnthropicBearerToken()) {
    credentials.bearerToken = true;
  } else if (!credentials.apiKey && process.env[GENERIC_API_KEY_ENV] && acceptsGenericKey(providerId)) {
    credentials.apiKey = process.env[GENERIC_API_KEY_ENV];
  }

  const usesOverride = role === 'scan' || !exploitModelConfigured();
  if (usesOverride && process.env.SHANNON_AI_BASE_URL) credentials.baseUrl = process.env.SHANNON_AI_BASE_URL;

  return credentials;
}

/**
 * In-memory credential store holding the selected provider's API key.
 *
 * pi ships the `CredentialStore` interface but no in-memory implementation — its
 * own store reads `auth.json` from disk. Shannon's credentials arrive as env vars
 * in an ephemeral container, so nothing may be read from or written to disk.
 */
class RuntimeCredentialStore implements CredentialStore {
  private readonly credentials = new Map<string, Credential>();

  constructor(providerId: string, { apiKey, bearerToken }: ProviderCredentials) {
    if (apiKey) {
      this.credentials.set(providerId, { type: 'api_key', key: apiKey });
    } else if (bearerToken) {
      // A stored entry without a key makes pi resolve the token from the environment, ahead of any
      // placeholder `apiKey` a --models-config file carries for the provider.
      this.credentials.set(providerId, { type: 'api_key' });
    }
  }

  async read(providerId: string): Promise<Credential | undefined> {
    return this.credentials.get(providerId);
  }

  async list(): Promise<readonly CredentialInfo[]> {
    return [...this.credentials].map(([providerId, credential]) => ({ providerId, type: credential.type }));
  }

  /** Serialized read-modify-write. `fn` returning undefined leaves the entry alone. */
  async modify(
    providerId: string,
    fn: (current: Credential | undefined) => Promise<Credential | undefined>,
  ): Promise<Credential | undefined> {
    const next = await fn(this.credentials.get(providerId));
    if (next !== undefined) {
      this.credentials.set(providerId, next);
    }
    return this.credentials.get(providerId);
  }

  async delete(providerId: string): Promise<void> {
    this.credentials.delete(providerId);
  }
}

/** The file pi reads credentials from: the agent dir's auth.json. */
function piAuthPath(): string {
  return path.join(getAgentDir(), 'auth.json');
}

/** Whether the host's pi credentials are mounted (auth.json present in the agent dir). */
export function piAuthPresent(): boolean {
  return existsSync(piAuthPath());
}

/** Path of the mounted pi model config, or undefined when the scan supplied none. */
export function modelsConfigPath(): string | undefined {
  return existsSync(MODELS_CONFIG_PATH) ? MODELS_CONFIG_PATH : undefined;
}

/**
 * Where pi persists remote model catalogues. Pinned to the writable agent dir because pi
 * otherwise derives it from `dirname(modelsPath)`, which is a read-only mount.
 */
function modelsStorePath(): string {
  return path.join(getAgentDir(), 'models-store.json');
}

/**
 * Build a ModelRuntime whose only credential is the one supplied. `allowModelNetwork`
 * refreshes the model catalogue over the network at scan start, so the registry reflects
 * models the pinned pi build predates. The fetch is bounded and falls back to the static
 * catalogue on timeout, so an unreachable endpoint cannot hang the scan. A mounted
 * `--models-config` overlays the catalogue and is reloaded on every refresh, so its
 * definitions take precedence.
 *
 * `modelsPath` is always explicit, never pi's default of `<agent dir>/models.json`: with no
 * `--models-config` it is null, which switches models.json off outright, so a stray file in
 * that shared dir cannot feed model definitions to a run that did not ask for them.
 * `modelsStorePath` is pinned to the writable agent dir, replacing pi's default
 * `dirname(modelsPath)` (a read-only mount) as the fetched catalogue's store.
 *
 * When the host's pi auth.json is present, the runtime reads it instead: pi's
 * disk-backed store resolves the credential. The mount is writable so OAuth
 * refreshes persist to the host for subsequent runs.
 */
export async function createModelRuntime(providerId: string, credentials: ProviderCredentials): Promise<ModelRuntime> {
  const modelsPath = modelsConfigPath();
  const modelSources = {
    modelsPath: modelsPath ?? null,
    ...(modelsPath ? { modelsStorePath: modelsStorePath() } : {}),
    allowModelNetwork: true,
    modelRefreshTimeoutMs: 10_000,
  };

  if (piAuthPresent()) {
    return ModelRuntime.create({ ...modelSources, authPath: piAuthPath() });
  }
  return ModelRuntime.create({ ...modelSources, credentials: new RuntimeCredentialStore(providerId, credentials) });
}

export interface ModelSelection {
  readonly model: Model<Api>;
  readonly modelRuntime: ModelRuntime;
  readonly modelId: string;
  readonly providerId: string;
  readonly credentialSource: 'api-key' | 'pi-auth' | 'ambient';
}

/**
 * Resolve a model against a runtime, returning undefined when the id is unknown.
 *
 * The model must exist in the runtime's registry, whether or not an endpoint override
 * is in play — a base URL changes the address and nothing else. A gateway serving a
 * model under its own name is described in a `--models-config` file, which puts a real
 * descriptor in the registry rather than guessing one from an unrelated model.
 */
export function resolveModel(
  modelRuntime: ModelRuntime,
  providerId: string,
  modelId: string,
  baseUrl: string | undefined,
): Model<Api> | undefined {
  const found = modelRuntime.getModel(providerId, modelId);
  if (!found) return undefined;

  const model = exploitModelConfigured() ? withoutServerFallback(found) : found;
  return baseUrl ? { ...model, baseUrl } : model;
}

/**
 * Drop the server-side fallback list some catalogue entries carry. It makes the provider answer a
 * refused request with another model, which would blur which model did the work once the scan
 * assigns models by role.
 */
function withoutServerFallback(model: Model<Api>): Model<Api> {
  const compat = model.compat as Record<string, unknown> | undefined;
  if (compat?.allowedFallbackModels === undefined) return model;
  const { allowedFallbackModels: _dropped, ...rest } = compat;
  return { ...model, compat: rest } as Model<Api>;
}

/**
 * Resolve a role's model setting, build a ModelRuntime primed with the provider's
 * credential, and look the model up in it.
 */
export async function resolveModelSelection(role: ModelRole = 'scan'): Promise<ModelSelection> {
  const { providerId, modelId } = resolveModelSpec(role);
  const credentials = resolveModelCredentials(role);

  const mountedPiAuth = piAuthPresent();
  const modelRuntime = await createModelRuntime(providerId, credentials);

  const model = resolveModel(modelRuntime, providerId, modelId, credentials.baseUrl);
  if (!model) {
    throw new Error(
      `Model not found in pi registry: provider="${providerId}" model="${modelId}". Browse valid providers and models at ${PI_CATALOG_URL}.`,
    );
  }

  let credentialSource: ModelSelection['credentialSource'] = 'ambient';
  if (mountedPiAuth) {
    credentialSource = 'pi-auth';
  } else if (credentials.apiKey) {
    credentialSource = 'api-key';
  }

  return {
    model,
    modelRuntime,
    modelId,
    providerId,
    credentialSource,
  };
}
