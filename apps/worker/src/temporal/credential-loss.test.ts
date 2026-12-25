import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, beforeEach, test } from 'node:test';
import type { Api, Model } from '@earendil-works/pi-ai';
import { ApplicationFailure } from '@temporalio/activity';
import { createModelHost } from '../ai/model-host.js';
import { createModelRuntime, resolveModelCredentials } from '../ai/models.js';
import { writeArtifact } from '../ai/reconciliation/artifact-store.js';
import {
  CAPELLA_SARIF_DRIVER_NAME,
  CAPELLA_SARIF_DRIVER_VERSION,
  CAPELLA_SARIF_INFORMATION_URI,
  CAPELLA_SARIF_SCHEMA,
} from '../ai/sast/sarif-profile.js';
import type { CapellaRecoveredFailure } from '../ai/sast/types.js';
import { createReconciliationActivityRegistry } from './reconcile-activities.js';
import { reconciliationClassDeadlineFrom } from './reconcile-activity-types.js';
import type { AgenticSastState } from './shared.js';
import { capellaLostCredential, isCredentialFailure } from './workflow-errors.js';

const CREDENTIAL_VARS = [
  'SHANNON_AI_MODEL',
  'SHANNON_AI_EXPLOIT_MODEL',
  'SHANNON_AI_BASE_URL',
  'SHANNON_AI_API_KEY',
  'ANTHROPIC_API_KEY',
  'ANTHROPIC_AUTH_TOKEN',
  'CLAUDE_CODE_OAUTH_TOKEN',
];
const SESSION_ID = 'scan';

let server: http.Server;
let baseUrl = '';
let requestCount = 0;
let workspacesDir = '';

before(async () => {
  server = http.createServer((request, response) => {
    request.resume();
    request.on('end', () => {
      requestCount += 1;
      response.writeHead(401, { 'content-type': 'application/json' });
      const error = { type: 'authentication_error', message: 'OAuth token has expired.' };
      response.end(JSON.stringify({ type: 'error', error }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  workspacesDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'shannon-credential-')));
  fs.mkdirSync(path.join(workspacesDir, SESSION_ID));
});

after(() => {
  server.close();
  fs.rmSync(workspacesDir, { recursive: true });
});

beforeEach(() => {
  for (const name of CREDENTIAL_VARS) delete process.env[name];
  requestCount = 0;
});

/** The production reconciliation activities, with a model whose every request answers 401. */
function reconciliationActivities() {
  return createReconciliationActivityRegistry({
    repositoryPath: workspacesDir,
    deliverablesDir: workspacesDir,
    workspacesDir,
    modelHost: createModelHost(async () => ({
      model: {
        id: 'm',
        name: 'm',
        provider: 'anthropic',
        api: 'anthropic-messages',
        baseUrl,
        reasoning: false,
        input: ['text'],
        cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
        contextWindow: 200_000,
        maxTokens: 8_000,
      } as Model<Api>,
      modelRuntime: await createModelRuntime('anthropic', resolveModelCredentials('scan')),
      modelId: 'm',
      providerId: 'anthropic',
      credentialSource: 'api-key',
    })),
    runtime: () => ({
      attempt: 1,
      cancellationSignal: new AbortController().signal,
      logger: { info() {}, warn() {}, error() {} },
      heartbeat() {},
    }),
  });
}

function classInput() {
  return {
    sessionId: SESSION_ID,
    vulnerabilityClass: 'injection' as const,
    classDeadlineMs: reconciliationClassDeadlineFrom(Date.now()),
  };
}

async function failureOf(run: () => Promise<unknown>): Promise<ApplicationFailure> {
  try {
    await run();
  } catch (error) {
    assert.ok(error instanceof ApplicationFailure);
    return error;
  }
  throw new Error('expected the activity to fail');
}

/** Group two findings, which is the smallest input that calls the model. */
async function formTasks(): Promise<ApplicationFailure> {
  const scope = { sessionId: SESSION_ID, workspacesDir, vulnerabilityClass: 'injection' as const, inputs: [] };
  const observations = ['A', 'B'].map((id) => ({
    producer_id: `INJ-VULN-${id}`,
    scan_source: 'vulnerability_analysis' as const,
    primary_preference: 'default' as const,
    vulnerability_type: 'SQLi',
  }));
  const producerRef = await writeArtifact({
    ...scope,
    artifactKind: 'producer-observations',
    body: {
      observations: observations as never,
      producer_queue: { path: 'q', blob_sha: '0'.repeat(40), digest: '0'.repeat(64) },
    },
    counts: { observations: 2 },
  });
  const supplementalRef = await writeArtifact({
    ...scope,
    artifactKind: 'supplemental-observations',
    body: {
      observations: [],
      provenance: [],
      drops: {
        unknown_cwe: 0,
        other_category: 0,
        malformed: 0,
        orphaned: 0,
        duplicate_sast_id: 0,
        enrichment_dropped: 0,
      },
      dropped_findings: [],
    },
    counts: { observations: 0 },
  });
  return failureOf(() =>
    reconciliationActivities().formClassExploitTasks({ ...classInput(), producerRef, supplementalRef }),
  );
}

/** Enrich one static-analysis finding of the class. */
async function enrichFindings(): Promise<ApplicationFailure> {
  const location = {
    artifactLocation: { uri: 'app/users.py', uriBaseId: '%SRCROOT%' },
    region: { startLine: 1 },
  };
  const sarif = JSON.stringify({
    $schema: CAPELLA_SARIF_SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: CAPELLA_SARIF_DRIVER_NAME,
            version: CAPELLA_SARIF_DRIVER_VERSION,
            informationUri: CAPELLA_SARIF_INFORMATION_URI,
            rules: [
              {
                id: 'CWE-89',
                name: 'SQL Injection',
                shortDescription: { text: 'SQL Injection' },
                fullDescription: { text: 'SQL Injection' },
                helpUri: 'https://cwe.mitre.org/data/definitions/89.html',
                properties: { cwe: 'CWE-89', tags: ['security'] },
              },
            ],
          },
        },
        results: [
          {
            ruleId: 'CWE-89',
            level: 'error',
            message: { text: 'Query built from user input' },
            locations: [{ physicalLocation: location }],
            codeFlows: [
              {
                threadFlows: [
                  {
                    locations: [
                      {
                        location: { physicalLocation: location, message: { text: 'Query runs' } },
                        importance: 'essential',
                      },
                    ],
                  },
                ],
              },
            ],
            properties: {
              severity: 'High',
              cwe: 'CWE-89',
              status: 'verified',
              description: 'Query built from user input',
              findingSubType: 'AGENT_SAST',
            },
          },
        ],
        properties: { repository: 'repo', totalFindings: 1 },
      },
    ],
  });
  const sarifPath = path.join(workspacesDir, SESSION_ID, 'capella.sarif');
  fs.writeFileSync(sarifPath, sarif);
  const ref = { path: sarifPath, sha256: createHash('sha256').update(sarif).digest('hex') };
  return failureOf(() =>
    reconciliationActivities().enrichClassSastObservations({ ...classInput(), sarif: ref as never }),
  );
}

test('an expired token during reconciliation keeps its type', async () => {
  for (const run of [formTasks, enrichFindings]) {
    process.env.ANTHROPIC_AUTH_TOKEN = 't';
    requestCount = 0;
    const failure = await run();
    assert.equal(requestCount, 1);
    assert.equal(failure.type, 'AuthenticationError');
    assert.equal(failure.nonRetryable, true);
    assert.equal(isCredentialFailure(new Error('activity failed', { cause: failure })), true);
  }
});

test('a rejected API key during reconciliation keeps its classification', async () => {
  process.env.ANTHROPIC_API_KEY = 'a';
  assert.equal((await formTasks()).type, 'TaskFormationModelError');
  assert.equal((await enrichFindings()).type, 'SastEnrichmentModelError');
});

test('agentic SAST loses its credential whether it failed or fell back to earlier findings', () => {
  const failed = (errorCode?: string): AgenticSastState => ({
    status: 'failed',
    failedStage: 'research',
    failedStageLabel: 'Research',
    error: 'failed',
    completedStages: [],
    warnings: [],
    durationMs: 1,
    ...(errorCode !== undefined && { errorCode }),
  });
  const recovered = (errorCode: string): AgenticSastState => {
    const recoveredFailure: CapellaRecoveredFailure = {
      failedStage: 'review',
      error: 'failed',
      errorCode,
      completedStages: ['research'],
    };
    return {
      status: 'succeeded',
      findingCount: 0,
      sarifSha256: '0'.repeat(64),
      coverage: 'reduced',
      warnings: [],
      durationMs: 1,
      recoveredFailure,
    };
  };

  assert.equal(capellaLostCredential(failed('authentication')), true);
  assert.equal(capellaLostCredential(recovered('authentication')), true);
  assert.equal(capellaLostCredential(failed('rate_limit')), false);
  assert.equal(capellaLostCredential(recovered('TIMEOUT')), false);
  assert.equal(capellaLostCredential(failed()), false);
  assert.equal(capellaLostCredential({ status: 'disabled' }), false);
});
