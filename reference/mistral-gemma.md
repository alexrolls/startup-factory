# Mistral and Gemma 4 through Vibe

Startup Factory runs hosted or self-hosted Mistral models and self-hosted Gemma 4 using the
[Mistral Vibe](https://docs.mistral.ai/vibe/code/cli/install-setup) coding CLI.
Vibe supplies file, shell and tool execution; Factory supplies the team roles,
review rules and task lifecycle. This integration uses existing command templates
and the native/protected-runner execution path.

## Install and configure

Install a reviewed Vibe release; these examples target **mistral-vibe 3.2.8**.
The command flags and configuration were checked against its tagged source.
Live provider compatibility still requires the acceptance checks below.
Factory fixes `VIBE_TEST_DISABLE_KEYRING=1` in its sanitized native environment.
This version-specific upstream switch disables Vibe's OS credential-store
reads and writes, including macOS direct keychain access; requalify it before
upgrading Vibe. A separate HOME by itself does not isolate an OS keyring.

```bash
uv tool install 'mistral-vibe==3.2.8'
uvx startup-factory@latest install --agent mistral-vibe
```

`--agent vibe` is an alias for `mistral-vibe`. Both install the complete skill
at `.agents/skills/startup-factory/`, which Vibe can discover in a trusted
project. The alias selects the installation path, not an inference model.
These aliases require Startup Factory 0.6.2 or newer. Before that release is
published, use this source checkout's own `bin/`, `config/` and `reference/`
paths rather than installing the older package with `@latest`.

In the installed `config/team.config.md`, set `TEAM_DEFAULT_CMD` to:

```text
TEAM_DEFAULT_CMD="vibe --model sf-mistral --prompt-file '{prompt_file}' --output text --auto-approve"
```

Remove any existing role-specific commands you want to inherit that default,
or set those roles to their intended CLI. Explicit role commands take precedence.
Run machine setup to resolve `vibe` and record its validated `VIBE_CLI_PATH`:

```bash
bash .agents/skills/startup-factory/bin/setup-machine.sh --skip-doctor
bash .agents/skills/startup-factory/bin/launch-team.sh config-value AGENT_SANDBOX_HOME
```

Merge the nonsecret [example presets](../config/vibe.config.example.toml) into
`<AGENT_SANDBOX_HOME>/.vibe/config.toml`. Provision the `.vibe` directory with
mode `0700`. Set the exact hosted or served model IDs, endpoints and
context limits for your deployment. `sf-mistral`, `sf-mistral-local` and
`sf-gemma4` are local aliases;
models available to your account/server may differ from the examples.

For hosted Mistral, run:

```bash
bash .agents/skills/startup-factory/bin/launch-team.sh login vibe
```

This invokes `vibe --setup` under the same dedicated HOME as tasks and doctor.
Choose **Use an API key** for unattended runs; interactive browser sign-in alone
does not establish programmatic API-key authentication. With the keyring disabled, Vibe saves API keys in the private
`<AGENT_SANDBOX_HOME>/.vibe/.env` credential file (mode `0600`).
The file contains `MISTRAL_API_KEY` and any separately configured server key.
Keep credentials out of prompts, team commands, repository files and
`AGENT_ENV_ALLOWLIST`. Factory does not use keys from an ordinary-home Vibe login or the OS keyring
under this pinned configuration. Neither `VIBE_HOME` nor
`VIBE_TEST_DISABLE_KEYRING` may be inherited through the environment allowlist.
The fixed switch is CLI behavior, not an OS access-control boundary: enforced
isolation still requires the protected runner.

## Use an open Mistral model on your server

The `sf-mistral-local` preset selects
[Devstral Small 2](https://huggingface.co/mistralai/Devstral-Small-2-24B-Instruct-2512)
through `http://127.0.0.1:8080/v1`, using Vibe's generic OpenAI-compatible provider.
[Mistral's serving guide](https://docs.mistral.ai/vibe/code/cli/offline-models)
uses `--tool-call-parser mistral` to parse tool calls and
`--enable-auto-tool-choice` to let the model request them. For a reviewed vLLM
installation with the weights and sufficient hardware, an example is:

```bash
vllm serve mistralai/Devstral-Small-2-24B-Instruct-2512 \
  --host 127.0.0.1 --port 8080 \
  --tool-call-parser mistral --enable-auto-tool-choice \
  --max-model-len 32768
```

The `32768` context budget is an example, not a hardware guarantee. Match
`max_context_length` to the actual server limit. Set the preset's `name` to the
exact served model ID if it differs, including when using vLLM's
`--served-model-name`. Select the alias for a role or task profile:

```text
BACKEND_CMD="vibe --model sf-mistral-local --prompt-file '{prompt_file}' --output text --auto-approve"
```

Keep the endpoint on a private network reachable by the native executor.
Loopback means that executor's host or network namespace; for a remote server,
replace `api_base` with its private address. If authentication is required,
uncomment `api_key_env_var = "MISTRAL_LOCAL_API_KEY"` in the provider and store
the key in `<AGENT_SANDBOX_HOME>/.vibe/.env` with mode `0600`. An unauthenticated
local server needs no hosted Mistral key or hosted login.

## Use Gemma 4 or mix models by role

Serve an instruct Gemma 4 model using a compatible inference server. Match
`name` in the preset to the exact served ID, such as
`google/gemma-4-31B-it`; a server-specific alias is also valid. Consult
[Google's vLLM guide](https://gemma.ai/deployment/vllm/) and
[Gemma 4 tool calling](https://gemma.ai/get-started/capabilities/function-calling/)
for the model and serving stack. Factory does not install weights or host the server.

The endpoint must support OpenAI-compatible chat completions, system messages,
streaming usage reporting and tool-call/tool-result round trips. Enable the
Gemma 4 chat template and tool parser appropriate to your server version.
Plain-text completions alone do not provide an agent. Set `max_context_length`
to the server's actual limit so Vibe can compact before requests exceed it.
Use a private endpoint reachable from the executor; loopback refers to that
executor's machine. Configure a separate server credential if required.

Set a role or task profile to the Gemma alias:

```text
BACKEND_CMD="vibe --model sf-gemma4 --prompt-file '{prompt_file}' --output text --auto-approve"
TASK_FAST_CMD="vibe --model sf-gemma4 --prompt-file '{prompt_file}' --output text --auto-approve"
```

`--prompt-file` passes the composed assignment without command-line size limits
and preserves file bytes, including trailing newlines. Keep its placeholder
quoted for paths containing spaces. Vibe remains the non-Claude runtime family,
so the default planning provider is native. Existing Claude/Codex/Gemini role
commands can be mixed with Vibe independently.

Headless Vibe denies tools requiring an unanswered approval. `--auto-approve`
is an explicit choice for a suitably isolated executor; alternatively configure
reviewed tool permissions. It supplies no OS isolation or Factory gate authority.
Factory does not add `--trust`: that flag trusts repository configuration,
hooks and plugins. Provision trust only after reviewing those files. The
example disables telemetry, update checks, MCP, connectors and nested Vibe
subagents, and keeps utility-model calls on the selected model. Review the
executor's complete configuration and network policy before claiming offline operation.

Enrolled Docker Sandboxes currently support OpenAI-only model credential custody.
Recognized Vibe entrypoints are rejected there; use a native/protected runner for these presets.
The new integration does not enroll providers or widen Docker network policy.

## Verify the selected configuration

After selecting the roster and every task override, run:

```bash
bash .agents/skills/startup-factory/bin/launch-team.sh doctor
```

Doctor sends a non-mutating challenge to each distinct command under the real
agent environment. It requires the exact token and exit zero. Missing keys,
unavailable aliases, server failures, extra output and timeouts fail visibly.
Vibe nonzero exits, including unfinished runs, remain failures.

Before relying on any selected model for delivery, run a disposable assignment which
reads a fixture, edits a file and executes its test. Record Vibe version, exact
model ID, server version, configured context, redacted final output, exit code,
tool results and resulting diff. A doctor pass proves startup/authentication;
it does not prove coding quality or tool compatibility. Offline regression
fixtures prove Factory wiring, not a live Mistral or Gemma 4 qualification.

Upstream references: [programmatic mode (3.2.8)](https://github.com/mistralai/mistral-vibe/blob/v3.2.8/docs/programmatic-mode.md),
[credentials](https://docs.mistral.ai/vibe/code/cli/api-keys-profiles),
[pinned keyring behavior](https://github.com/mistralai/mistral-vibe/blob/v3.2.8/vibe/utils/keyring.py),
[local endpoints](https://docs.mistral.ai/vibe/code/cli/offline-models), and
[configuration](https://docs.mistral.ai/vibe/code/cli/configuration-reference).
