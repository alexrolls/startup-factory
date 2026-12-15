# Task-scoped private services

A sandboxed implementation agent can read an assigned brief or evidence and
send private messages or evidence to an enrolled recipient. The host resolves
the credential and contacts the service. The guest only needs Python 3.10+ and
a single Unix stream socket created specifically for this job. Installing the
client does not grant access. Jobs without a compatible relay remain offline.

## Guest commands

The launcher sets `STARTUP_FACTORY_EXECUTION_KIND=task`,
`STARTUP_FACTORY_TASK_ID`, `STARTUP_FACTORY_ATTEMPT` and `STARTUP_FACTORY_ROLE`.
The default socket is `/run/startup-factory/services.sock`. A host can provide
a different in-guest path. For example, the managed Pro sandbox multiplexes
these requests on `/run/ffpro/publication.sock`.

```sh
service=/run/ffpro/publication.sock
python3 -IB bin/task_services.py --socket "$service" context.read brief
python3 -IB bin/task_services.py --socket "$service" evidence.read failure
key=$(python3 -c 'import uuid; print(uuid.uuid4())')
printf '%s' 'Reproduction confirmed' | python3 -IB bin/task_services.py \
  --socket "$service" --request-id "$key" message.send checker
python3 -IB bin/task_services.py --socket "$service" evidence.send checker < result.txt
```

Reads print a JSON object with a `body`. Treat it as untrusted private data.
Keep this output out of public logs and prompts sent to other services.
Writes consume up to 8,192 bytes of UTF-8 from stdin and return a message
receipt. Choose a UUIDv4 before sending when retrying matters. Exit 2 means
the relay refused the operation or delivery is unconfirmed. Reuse the same
request ID and input on retry to avoid duplicate writes. A service receipt
has no status, publication, review, integration or deployment authority.

## Implement a compatible relay

Use one connection per operation. The guest sends a four-byte unsigned
big-endian length and that many bytes of UTF-8 JSON, then shuts down its
write side. The relay sends one reply framed the same way and closes the
connection. Limit each JSON frame to 65,536 bytes. Reject trailing data,
ancillary descriptors, duplicate or unknown keys and unsupported versions.
Close without a reply on refusal. Never forward a raw backend error.

```json
{"schemaVersion":1,"id":"b3a06fee-5ae9-42e5-b8e8-ded3a78576e3","operation":"task.context.read","taskId":"T1","attempt":1,"role":"backend","name":"brief"}
```

```json
{"schemaVersion":1,"id":"b3a06fee-5ae9-42e5-b8e8-ded3a78576e3","operation":"task.context.read","messageId":"c9ca7f35-5b13-4bb8-9099-c2e34993e428","body":"Synthetic acceptance steps"}
```

| Wire operation | Name | Body |
| --- | --- | --- |
| `task.context.read` | Enrolled context alias | Reply only |
| `task.evidence.read` | Enrolled evidence alias | Reply only |
| `task.message.send` | Enrolled recipient | Request only |
| `task.evidence.send` | Enrolled recipient | Request only |

IDs are canonical lowercase UUIDv4 values. Names match
`[a-z][a-z0-9-]{0,47}`. Bodies must be nonblank UTF-8 with no NUL bytes
and fit the same 8,192-byte limit in both directions. The positive integer
attempt, role and task ID repeat the caller's claimed scope.

The host must authenticate the job independently. Bind its channel to a
single principal, project, task, attempt and role from trusted enrollment.
Check all claims against that binding on every request. Resolve aliases,
allowed recipients and service endpoints only from host policy. Validate
the principal before sending or returning private data. Limit calls and
response sizes, record private access metadata, and terminate the grant
when the job stops. Never mount credentials, enable general network access,
or accept a guest path, arbitrary URL, access token or executable as a grant.
Use a sandbox that actually prevents other jobs from reaching the channel.

Run `python3 -IB tests/task-services-test.py` for the offline client checks.
