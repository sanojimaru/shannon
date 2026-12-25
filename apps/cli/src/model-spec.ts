/**
 * Parsing for the model settings, `SHANNON_AI_MODEL=<provider>:<model-id>` and the optional
 * `SHANNON_AI_EXPLOIT_MODEL` that hands the exploitation agents to a second model.
 *
 * Mirrors apps/worker/src/ai/models.ts. The CLI cannot import from the worker
 * package (it ships as a standalone bundle), so the provider list and the parse
 * rule are duplicated here deliberately and must stay in sync.
 */

/**
 * Providers Shannon curates with their own credential variables, config sections,
 * and setup flows. Any other pi provider is reachable via the generic credential
 * path. Mirrors CURATED_PROVIDERS in apps/worker/src/ai/models.ts.
 */
export const CURATED_PROVIDERS = ['anthropic', 'openai', 'xai', 'amazon-bedrock'] as const;

export type CuratedProviderId = (typeof CURATED_PROVIDERS)[number];

export function isCuratedProvider(value: string): value is CuratedProviderId {
  return (CURATED_PROVIDERS as readonly string[]).includes(value);
}

/** Generic API key, honored for any provider Shannon does not curate. Mirrors the worker. */
export const GENERIC_API_KEY_ENV = 'SHANNON_AI_API_KEY';

/** Anthropic bearer token, such as the short-lived one an `ant` login issues. Mirrors the worker. */
export const ANTHROPIC_BEARER_TOKEN_ENV = 'ANTHROPIC_AUTH_TOKEN';

/**
 * Env vars carrying each curated provider's credential, in precedence order. Any one of
 * them satisfies the provider. Mirrors PROVIDER_API_KEY_ENV in apps/worker/src/ai/models.ts,
 * where the Anthropic bearer token is declared apart because pi handles it differently.
 */
export const PROVIDER_API_KEY_ENV: Readonly<Record<CuratedProviderId, readonly string[]>> = {
  anthropic: ['ANTHROPIC_API_KEY', 'CLAUDE_CODE_OAUTH_TOKEN', ANTHROPIC_BEARER_TOKEN_ENV],
  openai: ['OPENAI_API_KEY'],
  xai: ['XAI_API_KEY'],
  'amazon-bedrock': ['AWS_BEARER_TOKEN_BEDROCK'],
};

/** Additional env vars a curated provider requires beyond its API key. All must be set. */
export const PROVIDER_EXTRA_ENV: Readonly<Record<CuratedProviderId, readonly string[]>> = {
  anthropic: [],
  openai: [],
  xai: [],
  'amazon-bedrock': ['AWS_REGION'],
};

/** Human-readable credential requirement, used in "nothing configured" errors. */
export const PROVIDER_CREDENTIAL_HINT: Readonly<Record<CuratedProviderId, string>> = {
  anthropic: 'ANTHROPIC_API_KEY (or CLAUDE_CODE_OAUTH_TOKEN, or ANTHROPIC_AUTH_TOKEN)',
  openai: 'OPENAI_API_KEY',
  xai: 'XAI_API_KEY',
  'amazon-bedrock': 'AWS_REGION and AWS_BEARER_TOKEN_BEDROCK',
};

/** `exploit` is the exploitation agents and their sub-tasks, `scan` everything else. Mirrors the worker. */
export type ModelRole = 'scan' | 'exploit';

/** The variable naming each role's model. Mirrors MODEL_ROLE_ENV in apps/worker/src/ai/models.ts. */
export const MODEL_ROLE_ENV: Readonly<Record<ModelRole, string>> = {
  scan: 'SHANNON_AI_MODEL',
  exploit: 'SHANNON_AI_EXPLOIT_MODEL',
};

/** Model used when SHANNON_AI_MODEL is unset. */
export const DEFAULT_MODEL_SPEC = 'anthropic:claude-sonnet-4-6';

export interface ModelSpec {
  providerId: string;
  modelId: string;
}

/**
 * Parse a `<provider>:<model-id>` spec. Splits on the first colon only, so colons
 * inside a model ID survive (`amazon-bedrock:us.anthropic.claude-opus-4-5-20251101-v1:0`).
 * The provider id is passed through as given — the worker's preflight validates it
 * against pi. Returns an error string rather than throwing, for the CLI's flow.
 */
export function parseModelSpec(spec: string, envName: string = MODEL_ROLE_ENV.scan): ModelSpec | string {
  const trimmed = spec.trim();
  const separator = trimmed.indexOf(':');
  const malformed = `${envName} must be "<provider>:<model-id>", got "${trimmed}". Example: ${DEFAULT_MODEL_SPEC}`;
  if (separator === -1) return malformed;

  const providerId = trimmed.slice(0, separator).trim();
  const modelId = trimmed.slice(separator + 1).trim();
  if (!providerId || !modelId) return malformed;

  return { providerId, modelId };
}

/** Whether the exploitation agents have a model setting of their own. */
export function exploitModelConfigured(): boolean {
  return Boolean(process.env[MODEL_ROLE_ENV.exploit]?.trim());
}

/** The roles with a model setting of their own, in display order. */
export function configuredModelRoles(): readonly ModelRole[] {
  return exploitModelConfigured() ? ['scan', 'exploit'] : ['scan'];
}

/** Resolve a role's model spec from the environment, or an error string. */
export function resolveModelSpec(role: ModelRole = 'scan'): ModelSpec | string {
  if (role === 'exploit' && exploitModelConfigured()) {
    return parseModelSpec(process.env[MODEL_ROLE_ENV.exploit] ?? '', MODEL_ROLE_ENV.exploit);
  }
  return parseModelSpec(process.env.SHANNON_AI_MODEL || DEFAULT_MODEL_SPEC);
}

/**
 * Whether a provider may fall back to the generic key. Bedrock never does. When the two models use
 * different providers, the generic key belongs to the one that has no variable of its own.
 */
export function acceptsGenericKey(providerId: string, providers: readonly string[]): boolean {
  if (providerId === 'amazon-bedrock') return false;
  const providersDiffer = new Set(providers).size > 1;
  return !providersDiffer || !isCuratedProvider(providerId);
}

/** Why the two models cannot be told apart by their credentials, or undefined. Mirrors the worker. */
export function modelPairConflict(scan: ModelSpec, exploit: ModelSpec, usesPiAuth: boolean): string | undefined {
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
