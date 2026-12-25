# AI Providers

By default, one model runs the entire scan — pre-recon, recon, vulnerability analysis, exploitation, and reporting. A single setting names both the provider and the model:

```bash
export SHANNON_AI_MODEL=<provider>:<model-id>
```

The provider half decides where the request goes, which credential is used, and which API dialect is spoken. You never configure those separately. To run exploitation on a different model, see [Separate model for exploitation](#separate-model-for-exploitation).

> [!WARNING]
> **Shannon does not mask secrets before they reach the model.** The username, password, and TOTP secret from your config are written into the prompts of the agents that log in, and whatever the target returns is sent as the agents read it. Use test accounts, and choose providers you may share this data with.

## Supported providers

| Provider | Value | Credential |
| --- | --- | --- |
| Anthropic | `anthropic` | `SHANNON_AI_API_KEY` (or `CLAUDE_CODE_OAUTH_TOKEN`, or [`ANTHROPIC_AUTH_TOKEN`](#short-lived-login-token)) |
| OpenAI | `openai` | `SHANNON_AI_API_KEY` |
| xAI | `xai` | `SHANNON_AI_API_KEY` |
| AWS Bedrock | `amazon-bedrock` | `AWS_REGION` and `AWS_BEARER_TOKEN_BEDROCK` |

> [!WARNING]
> **xAI is currently unsupported.** xAI models have recently started refusing cyber-security workloads, and xAI does not offer a cyber verification program like Anthropic and OpenAI. Shannon checks for this before every scan and stops with `XaiCyberAccessError` when xAI declines. Use another provider for now. See [Cyber safeguards](#cyber-safeguards-do-this-before-your-first-scan).

`SHANNON_AI_API_KEY` holds the key for whichever provider `SHANNON_AI_MODEL` names. Bedrock is the exception — it authenticates through its `AWS_` variables only. If `SHANNON_AI_MODEL` is unset, Shannon uses `anthropic:claude-sonnet-4-6`.

Anthropic, OpenAI, and xAI also accept their native variables (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `XAI_API_KEY`); if one of those is set, it is used instead of `SHANNON_AI_API_KEY`.

Shannon forwards only the selected providers' credentials into the scan container. Keys for other providers stay on your machine.

### Any other provider

Shannon accepts any provider and model present in the Pi harness catalogue. Browse them at [pi.dev/models](https://pi.dev/models).

```bash
export SHANNON_AI_API_KEY=your-api-key                     # the provider's key — or the gateway's when a base URL is set
export SHANNON_AI_MODEL=openrouter:moonshotai/kimi-k3      # <provider>:<model-id>
export SHANNON_AI_BASE_URL=https://llm-gateway.example.com # optional: route through a proxy or LLM gateway
```

This path covers providers whose credential is a single API key. Providers that need more than that are not currently supported.

A model the catalogue does not carry is reachable by describing it yourself. See [Custom model configuration](#custom-model-configuration).

`npx @keygraph/shannon setup` exposes this as the **Other provider** option.

> [!IMPORTANT]
> Models are validated against the harness catalogue, but capability varies. A model that does not follow Shannon's instructions or tool-use constraints reliably will produce weaker pentests. Evaluate the model you choose against your own targets before depending on its results.

## Cyber safeguards (do this before your first scan)

Anthropic and OpenAI both apply real-time safeguards to cyber-security workloads. Shannon is exactly such a workload. If a safeguard engages mid-run, the model can refuse, and the scan fails partway through rather than at the start.

Review each vendor's guidance and complete the verification or enrollment they ask of legitimate security testers before running Shannon:

- Anthropic - [Real-time cyber safeguards on Claude Opus and Sonnet](https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude-opus-and-sonnet)
- OpenAI - [Cyber](https://chatgpt.com/cyber)

This applies to the Anthropic and OpenAI providers, including when either is reached through an LLM gateway. Bedrock serves Claude models and is subject to Anthropic's safeguards as well.

xAI models have recently started refusing cyber-security workloads as well, and xAI does not offer a verification program to apply for. Using xAI models with Shannon is unsupported for now.

To confirm your model is ready before committing to a full scan, add `--validate-model` to `start`:

```bash
npx @keygraph/shannon start -u https://your-app.com -r /path/to/repo --validate-model
```

The run performs the preflight model checks only — credential and registry resolution for any provider, plus a single cyber-access verification against Anthropic, OpenAI, and xAI that trips the cyber safeguard if your account is not approved — then stops. No pentest or report is produced, and it needs no config. A decline fails the run with the vendor's enrollment link. For xAI, which has no enrollment, the run fails with a note that xAI is unsupported for now.

## Separate model for exploitation

`SHANNON_AI_EXPLOIT_MODEL` hands the exploitation agents, and only those, to a second model. Leave it unset and one model runs the whole scan.

| Setting | What it runs |
| --- | --- |
| `SHANNON_AI_EXPLOIT_MODEL` | The six exploitation agents (injection, XSS, auth, authz, SSRF, miscellaneous) and the sub-tasks they start |
| `SHANNON_AI_MODEL` | Everything else: login validation, pre-recon, recon, vulnerability analysis, Agentic SAST, finding reconciliation, and the report |

For example, Claude for the analysis and a self-hosted model for exploitation:

```bash
export SHANNON_AI_MODEL=anthropic:claude-opus-5-6
export ANTHROPIC_API_KEY=your-anthropic-key
export SHANNON_AI_EXPLOIT_MODEL=llama:<model-id>
export SHANNON_AI_API_KEY=your-server-key
./shannon start -u https://example.com -r ./my-repo --models-config ./models.json
```

```json
{
  "providers": {
    "anthropic": {
      "models": [
        {
          "id": "claude-opus-5-6",
          "name": "Claude Opus 5.6",
          "api": "anthropic-messages",
          "baseUrl": "https://api.anthropic.com",
          "reasoning": true,
          "input": ["text", "image"],
          "cost": { "input": 4, "output": 20, "cacheRead": 0.2, "cacheWrite": 5 },
          "contextWindow": 1000000,
          "maxTokens": 128000,
          "thinkingLevelMap": { "off": null, "minimal": null, "low": "low", "medium": "medium", "high": "high", "xhigh": "xhigh", "max": "max" },
          "compat": {
            "forceAdaptiveThinking": true,
            "supportsTemperature": false,
            "supportsMidConvoEffort": true,
            "supportsMidConvoSystemMessages": true,
            "supportsMidConvoToolChanges": true,
            "supportsStrictTools": true
          }
        }
      ]
    },
    "llama": {
      "baseUrl": "http://host.docker.internal:8000/v1",
      "api": "openai-completions",
      "apiKey": "placeholder",
      "models": [{ "id": "<model-id>", "contextWindow": 128000, "maxTokens": 16384 }]
    }
  }
}
```

The Claude Opus 5.6 entry is needed because the catalogue served to the Pi version Shannon pins does not list that model. Keep `thinkingLevelMap` and `compat` as shown: without them, requests take a form the model rejects.

### Credentials and endpoints

- When the two models use different providers, a provider with its own variable (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `XAI_API_KEY`, the `AWS_` pair) uses only that variable. `SHANNON_AI_API_KEY` goes only to a provider that has none.
- `SHANNON_AI_BASE_URL` applies to `SHANNON_AI_MODEL` only. The exploit model takes its endpoint from the catalogue or `--models-config`.
- Shannon refuses to start when it cannot tell the credentials apart: two different providers that both rely on `SHANNON_AI_API_KEY`, or one provider for both models together with `SHANNON_AI_BASE_URL`.
- Both credentials are present in the scan container, where the agents have shell access.

In `~/.shannon/config.toml` the setting is `core.exploit_model`, and each provider keeps its own section. The setup wizard does not ask for it.

### Refusals

With two models, the cyber-access check sends exploitation work only to the exploit model. An Anthropic or xAI scan model is asked for code analysis instead, tracing input to a sink with no attack commands. OpenAI models get the same access check in either role. A failure names the model at fault in its reference code: `scan-model` or `exploit-model`.

A refusal during the scan is a failure. Shannon does not switch models, reword the prompt, or report the class as clean, and a refused sub-task fails the agent that started it. A refused turn appears as `rawStopReason: "refusal"` in the scan's `error.log`.

**The report is the step most likely to be refused.** It runs on `SHANNON_AI_MODEL` and reads the exploitation evidence, including the attack requests and responses. If it fails, the evidence stays in the workspace: start again with the same `-w` name and only the report reruns.

Changing either model between runs of a workspace works as it does for `SHANNON_AI_MODEL`: completed agents are kept, and the remaining ones use the new setting.

## Claude cyber access

Anthropic's [Cyber Verification Program](https://support.claude.com/en/articles/14604842-cyber-verification-program) grants access by tier. Defense Access covers security operations and vulnerability triage and validation. Penetration testing, red teaming, and exploit development belong to Red Team Access. Confirm with Anthropic which tier covers your use of Shannon, including the analysis steps.

There is no API mode or header for this, and Shannon has no flag for it. An admin of the approved organization assigns the program to a workspace other than the default one in the Claude Console, and requests made with that workspace's credential get the access.

The program's [security requirements](https://support.claude.com/en/articles/17202708-cyber-verification-program-security-requirements) limit credentials:

- Under Defense Access, API keys must be replaced at least every 7 days, and long-lived keys may not be used from February 28, 2027. Red Team Access does not permit static keys at all.
- Workload Identity Federation is the replacement for automated use. **Shannon does not support it yet**: preflight requires a key or token, and the federation variables are not passed to the container.

Claude Opus 5.6 also requires 30-day data retention, so organizations with zero data retention cannot use it unless Anthropic has authorized them.

### Short-lived login token

`ANTHROPIC_AUTH_TOKEN` accepts a bearer token, such as the one the `ant` CLI issues after `ant auth login`. Get it immediately before the start, in the same command, so it is never written to a file:

```bash
ANTHROPIC_AUTH_TOKEN="$(ant auth print-credentials --access-token)" ./shannon start -u https://example.com -r ./my-repo -w my-audit
```

`ANTHROPIC_API_KEY` and `CLAUDE_CODE_OAUTH_TOKEN` take precedence when set. With one model, `SHANNON_AI_API_KEY` does too, so leave it unset to use the token. With `SHANNON_AI_EXPLOIT_MODEL` set, the token takes precedence over `SHANNON_AI_API_KEY` for Anthropic. Do not put this token in any of these variables: it would be sent as a Claude Code login.

`~/.shannon/config.toml` has no setting for this token, and a file that selects Anthropic without `api_key` or `oauth_token` is rejected. To use only the token, configure the `npx` CLI through environment variables and leave that file out.

The token lasts a few hours and is not refreshed inside the container, so a long scan can outlive it. The scan then stops with `AuthenticationError` before the report, including when the expiry hits Agentic SAST or finding reconciliation. Run the same command again with a new token and the same `-w` name; completed agents are not repeated. An expiry before the first agent completes leaves nothing to resume, so start a new scan. With `SHANNON_MAX_CONCURRENCY` set, Agentic SAST finishes before the first agent starts, so an expiry during it in a new scan also needs a new scan.

## Suggested models

These are the models `npx @keygraph/shannon setup` offers, best-first. They are suggestions: the wizard also takes a typed model ID, and `SHANNON_AI_MODEL` accepts any model in the provider's catalogue.

| Provider | Suggested model IDs |
| --- | --- |
| `anthropic` | `claude-sonnet-5`, `claude-opus-5`, `claude-sonnet-4-6`, `claude-opus-4-8`, `claude-opus-4-7`, `claude-haiku-4-5-20251001` |
| `openai` | `gpt-6-sol`, `gpt-5.6-sol`, `gpt-5.5`, `gpt-5.4` |
| `xai` | `grok-4.7` (unsupported for now, see [Cyber safeguards](#cyber-safeguards-do-this-before-your-first-scan)) |
| `amazon-bedrock` | `us.anthropic.claude-sonnet-4-6`, `us.anthropic.claude-opus-4-8`, `us.anthropic.claude-opus-4-7` |

Bedrock IDs are region-prefixed and must be enabled in your account, so the ID that works for you may differ from the one listed here.

## Switching provider

The pattern is learned once: export the provider's key, name the model. Two lines change, nothing else.

Anthropic (default):

```bash
export SHANNON_AI_API_KEY=sk-ant-...
export SHANNON_AI_MODEL=anthropic:claude-sonnet-4-6
```

OpenAI:

```bash
export SHANNON_AI_API_KEY=sk-...
export SHANNON_AI_MODEL=openai:gpt-6-sol
```

xAI (unsupported for now, see [Cyber safeguards](#cyber-safeguards-do-this-before-your-first-scan)):

```bash
export SHANNON_AI_API_KEY=xai-...
export SHANNON_AI_MODEL=xai:grok-4.7
```

Source-build mode reads the same variables from a `.env` file.

## AWS Bedrock

Run `npx @keygraph/shannon setup` and select **AWS Bedrock**, or export directly:

```bash
export AWS_REGION=us-east-1
export AWS_BEARER_TOKEN_BEDROCK=your-bearer-token
export SHANNON_AI_MODEL=amazon-bedrock:us.anthropic.claude-opus-4-8
```

Bedrock uses bearer-token authentication only. IAM access keys, session tokens, assumed roles, and instance profiles are not supported. The model must be enabled in your region.

## Custom base URL

`SHANNON_AI_BASE_URL` routes model traffic through a proxy or LLM gateway instead of the provider's default endpoint — an LLM gateway such as LiteLLM, a regional endpoint, or any other host you choose. It is a plain endpoint override: it changes only *where* requests go. The provider half of `SHANNON_AI_MODEL` still decides which credential is sent and which API dialect is spoken, and that is unchanged by the base URL.

This works for **any** provider, curated or not, subject to two rules. A provider's dialect is fixed, so the endpoint you point at must speak that provider's dialect:

| Provider prefix | Dialect the endpoint must speak |
| --- | --- |
| `anthropic:` | Anthropic Messages |
| `openai:` | OpenAI Responses |

And the model ID must still resolve in the harness catalogue. A base URL changes only the address; it grants no exemption from that check. A gateway serving a model under its own name needs that name described in a [custom model configuration](#custom-model-configuration) file.

Anthropic Messages LLM gateway:

```bash
export SHANNON_AI_API_KEY=sk-ant-...
export SHANNON_AI_MODEL=anthropic:claude-sonnet-4-6
export SHANNON_AI_BASE_URL=https://llm-gateway.example.com
```

OpenAI Responses LLM gateway:

```bash
export SHANNON_AI_API_KEY=sk-...
export SHANNON_AI_MODEL=openai:gpt-6-sol
export SHANNON_AI_BASE_URL=https://llm-gateway.example.com/v1
```

For `openai:` and `openai-codex:`, preflight confirms OpenAI cyber access by sending the `access_programs` request field, so any base URL you set must forward that field to OpenAI. An endpoint that rejects it fails the scan with `CyberAccessUnverifiedError`.

`npx @keygraph/shannon setup` configures a base URL two ways: **Custom Base URL** covers the common Anthropic Messages and OpenAI Responses LLM gateways, and **Other provider** takes any provider ID plus an optional base URL of its own.

## Custom model configuration

A custom model configuration is a Pi `models.json` file that describes a model the harness catalogue does not carry: one a router or gateway serves under its own ID, or a local server (see [Local and self-hosted models](#local-and-self-hosted-models)). You pass it with `--models-config`, and Shannon merges its definitions over the catalogue so `SHANNON_AI_MODEL` can then name the model like any other:

```bash
npx @keygraph/shannon start -u https://example.com -r /path/to/repo --models-config ./models.json
```

```bash
./shannon start -u https://example.com -r ./my-repo --models-config ./models.json
```

[pi.dev/models](https://pi.dev/models) supplies the file contents. Find the model under the provider you want, since the same model has a different ID per provider, then open its page and expand **Show configuration** for a ready-to-paste snippet:

```json
{
  "providers": {
    "openrouter": {
      "apiKey": "YOUR_API_KEY",
      "models": [
        {
          "id": "z-ai/glm-5.3",
          "name": "Z.ai: GLM 5.3",
          "reasoning": true,
          "input": [
            "text"
          ],
          "thinkingLevelMap": {
            "off": null,
            "minimal": null,
            "low": "low",
            "medium": null,
            "high": "high",
            "xhigh": null,
            "max": "max"
          },
          "contextWindow": 1048576,
          "maxTokens": 943718,
          "cost": {
            "input": 1.4,
            "output": 4.4,
            "cacheRead": 0.26,
            "cacheWrite": 0
          },
          "compat": {
            "supportsDeveloperRole": false,
            "thinkingFormat": "openrouter"
          }
        }
      ],
      "api": "openai-completions",
      "baseUrl": "https://openrouter.ai/api/v1"
    }
  }
}
```

Then name the model the usual way:

```bash
export SHANNON_AI_API_KEY=your-api-key
export SHANNON_AI_MODEL=openrouter:z-ai/glm-5.3
```

Leave `YOUR_API_KEY` exactly as it is. Shannon sends the credential from your environment, and that takes precedence over anything the file declares, so the file describes the model and never has to hold a secret.

Pi's [models documentation](https://pi.dev/docs/latest/models) describes the full format, including provider routing preferences and compatibility flags.

## Local and self-hosted models

Ollama, LM Studio, vLLM, and any other OpenAI-compatible server are reached through the same mechanism. Describe the server as a provider in a model config file, then name its model with `SHANNON_AI_MODEL`.

> [!IMPORTANT]
> Use `host.docker.internal`, not `localhost`. The scan runs inside a container, so `localhost` points at the container itself rather than at your machine.

A `models.json` for Ollama:

```json
{
  "providers": {
    "ollama": {
      "baseUrl": "http://host.docker.internal:11434/v1",
      "api": "openai-completions",
      "apiKey": "ollama",
      "models": [
        { "id": "<model-id>" }
      ]
    }
  }
}
```

Then name the model and run:

```bash
export SHANNON_AI_API_KEY=ollama                  # any value, see below
export SHANNON_AI_MODEL=ollama:<model-id>
./shannon start -u https://example.com -r ./my-repo --models-config ./models.json
```

LM Studio and vLLM take the same shape on their own ports, `http://host.docker.internal:1234/v1` and `http://host.docker.internal:8000/v1` respectively. The provider name is yours to choose, and only has to match the prefix in `SHANNON_AI_MODEL`.

`SHANNON_AI_API_KEY` is still required even though a local server ignores it. Shannon checks that the selected provider has a credential before it starts, so set it to any placeholder value. It is sent to your server and discarded.

> [!IMPORTANT]
> Shannon drives every phase through multi-turn tool use. Capability varies, and a model that does not follow Shannon's instructions or tool-use constraints reliably will produce weaker pentests than a frontier model, so take this path only if you know how your chosen model behaves.

Some servers need compatibility flags. If a reasoning-capable model is rejected, turn off the roles it does not understand, at either provider or model level:

```json
"compat": { "supportsDeveloperRole": false, "supportsReasoningEffort": false }
```

Pi's [models documentation](https://pi.dev/docs/latest/models) lists the full set of compatibility flags and local-runtime options.

## Slow model endpoints

If your model endpoint responds slowly or accepts only a few requests at a time, such as a gateway or proxy with tight rate limits, two settings help a scan finish:

| Variable | Effect | Accepted values | Unset |
| --- | --- | --- | --- |
| `SHANNON_MAX_CONCURRENCY` | The most pentest agents running at once | A whole number from 1 to 6 | Up to 6 at once |
| `SHANNON_AGENT_TIMEOUT_HOURS` | How long one pentest agent attempt may run before it is retried | A whole number from 1 to 12 | 2 hours |

For example:

```bash
export SHANNON_MAX_CONCURRENCY=1
export SHANNON_AGENT_TIMEOUT_HOURS=6
```

When `SHANNON_MAX_CONCURRENCY` is set, Agentic SAST (if enabled) finishes before the pentest starts and follows the same limit, so at most that many agents run at once. The scan takes longer, but the results are the same.

## OpenAI Codex (ChatGPT Plus/Pro subscription)

A ChatGPT Plus or Pro Codex subscription can run Shannon. Shannon reuses a login created by Pi.

Before running a pentest, review the [cyber safeguards requirements](#cyber-safeguards-do-this-before-your-first-scan).

1. Install Pi by following the instructions at [pi.dev](https://pi.dev).
2. Start Pi by running `pi` in your terminal, then run `/login`, choose **Sign in with an account**, then choose **OpenAI Codex (legacy)** and complete the browser sign-in. This creates `~/.pi/agent/auth.json` with an `openai-codex` entry.

3. Select a Codex model and enable Pi authentication:

   ```bash
   export SHANNON_USE_PI_AUTH=1
   export SHANNON_AI_MODEL=openai-codex:gpt-6-sol
   ```

4. In npx mode, run `npx @keygraph/shannon start ...` from the same shell. In source-build mode, add the two variables to `.env` and run `./shannon start ...`.

Supported Codex models are `gpt-6-sol`, `gpt-5.6-sol`, `gpt-5.5`, and `gpt-5.4`.

## xAI (Grok subscription)

> [!WARNING]
> **Unsupported for now.** xAI models have recently started refusing cyber-security workloads, and xAI does not offer a cyber verification program to apply for. Scans on xAI models, including through a subscription, stop with `XaiCyberAccessError` before the pentest starts. The steps below are kept for when this changes.

An xAI subscription can run Shannon. Shannon reuses a login created by Pi.

1. Install Pi by following the instructions at [pi.dev](https://pi.dev).
2. Start Pi by running `pi` in your terminal, then run `/login`, choose **Sign in with an account**, then choose **xAI** and complete the browser sign-in. This creates `~/.pi/agent/auth.json` with an `xai` entry.

3. Select an xAI model and enable Pi authentication:

   ```bash
   export SHANNON_USE_PI_AUTH=1
   export SHANNON_AI_MODEL=xai:grok-4.7
   ```

4. In npx mode, run `npx @keygraph/shannon start ...` from the same shell. In source-build mode, add the two variables to `.env` and run `./shannon start ...`.

The suggested Grok model is `grok-4.7`.

## Claude Code subscription

A Claude Pro or Max subscription can run Shannon in either of two ways: a Claude Code OAuth token, or a login created by Pi.

Before running a pentest, review the [cyber safeguards requirements](#cyber-safeguards-do-this-before-your-first-scan).

### Option 1: Claude Code OAuth token

1. Generate a Claude Code OAuth token:

   ```bash
   claude setup-token
   ```

2. Provide the token to Shannon:
   - In npx mode, run `npx @keygraph/shannon setup`, choose **Anthropic**, select **OAuth Token**, and enter the token. Or export it directly:

     ```bash
     export SHANNON_AI_API_KEY=your-oauth-token
     export SHANNON_AI_MODEL=anthropic:claude-sonnet-4-6
     ```

   - In source-build mode, add the two variables to `.env`.

3. In npx mode, run `npx @keygraph/shannon start ...` from the same shell. In source-build mode, add the two variables to `.env` and run `./shannon start ...`.

### Option 2: Pi login

1. Install Pi by following the instructions at [pi.dev](https://pi.dev).
2. Start Pi by running `pi` in your terminal, then run `/login`, choose **Sign in with an account**, then choose **Anthropic** and complete the browser sign-in. This creates `~/.pi/agent/auth.json` with an `anthropic` entry.

3. Select a Claude model and enable Pi authentication:

   ```bash
   export SHANNON_USE_PI_AUTH=1
   export SHANNON_AI_MODEL=anthropic:claude-sonnet-4-6
   ```

4. In npx mode, run `npx @keygraph/shannon start ...` from the same shell. In source-build mode, add the two variables to `.env` and run `./shannon start ...`.

Any model from the [suggested models](#suggested-models) list for `anthropic` works with either option.

## Validation

Checks run before a scan starts, so mistakes fail immediately rather than partway through a run:

- **Provider and model ID** — validated against the Pi harness catalogue. An unknown provider or model ID fails preflight with a pointer to [pi.dev/models](https://pi.dev/models). To run a model the catalogue does not carry, describe it with [`--models-config`](#custom-model-configuration).
- **Model configuration** — when `--models-config` is passed, the file is parsed and schema-checked before the scan starts, and a fault fails preflight with the offending field named.
- **Credential presence** — validated for each selected provider, or read from Pi when `SHANNON_USE_PI_AUTH=1`.
- **Credential validity** — one minimal request against each model the scan will use, so a rejected key, an exhausted quota, or a model the account cannot reach fails before any agent runs. Bedrock included: its bearer token and region go through the same probe.

## Migrating from the three-tier configuration

Earlier versions took three model variables. They no longer do anything — replace them with `SHANNON_AI_MODEL`.

| Before | Now |
| --- | --- |
| `ANTHROPIC_SMALL_MODEL`, `ANTHROPIC_MEDIUM_MODEL`, `ANTHROPIC_LARGE_MODEL` | a single `SHANNON_AI_MODEL` |
| `CLAUDE_CODE_USE_BEDROCK=1` plus three Bedrock model IDs | `SHANNON_AI_MODEL=amazon-bedrock:<model-id>` |
| `ANTHROPIC_BASE_URL` + `ANTHROPIC_AUTH_TOKEN` selected a provider | `SHANNON_AI_BASE_URL` overrides the endpoint; `SHANNON_AI_MODEL` selects the provider |

In `~/.shannon/config.toml`, the `[models]` section and `bedrock.use` are gone, each provider has its own section, and the model lives at `core.model`:

```toml
[core]
model = "anthropic:claude-sonnet-4-6"
# base_url = "https://llm-gateway.example.com"

[anthropic]
api_key = "your-api-key"
```

Re-run `npx @keygraph/shannon setup` to regenerate the file.
