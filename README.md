<p align="center"><img src="docs/banner.svg" alt="owl-compose-doctor" width="100%"></p>

# owl-compose-doctor

[![CI](https://github.com/fsinama/owl-compose-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/fsinama/owl-compose-doctor/actions/workflows/ci.yml)

CLI auditor for docker-compose files that checks security, healthchecks, resource limits and volume hygiene, with line-accurate findings.

## Problem

A compose file that works is not a compose file that is safe to leave running: a mounted Docker socket, a database published on every interface, a hard-coded password or a service without healthcheck all start fine. owl-compose-doctor reads the file without starting anything and points at the exact line.

## Quick start

```bash
npm install -g github:fsinama/owl-compose-doctor
owl-compose-doctor                       # every compose file under the current directory
owl-compose-doctor docker-compose.yml
owl-compose-doctor --format github .     # annotations in GitHub Actions
```

## Example

Input, `docker-compose.yml`:

```yaml
services:
  db:
    image: postgres
    environment:
      - POSTGRES_PASSWORD=hunter2
    ports:
      - "5432:5432"
    volumes:
      - pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD", "pg_isready"]
```

Output:

```text
docker-compose.yml
  2:3     warning db: no memory limit: one leaking container can exhaust the host  [memory-limit]
  2:3     warning db: security_opt lacks no-new-privileges:true  [no-new-privileges]
  2:3     warning db: no restart policy: the service stays down after a crash or reboot  [restart-policy]
  3:12    warning db: image 'postgres' has no tag and resolves to latest  [image-tag]
  5:9     error   db: 'POSTGRES_PASSWORD' has a hard-coded value; use ${POSTGRES_PASSWORD}, an env_file or a secret  [plaintext-secret]
  7:9     warning db: PostgreSQL port 5432 is published on all interfaces; bind it to 127.0.0.1 or drop it  [exposed-port]
  9:9     error   db: named volume 'pgdata' is not declared under top-level volumes  [undeclared-volume]

1 file checked: 2 errors, 5 warnings
```

The exit code is `0` when there are no errors, `1` when there are errors (or more warnings than `--max-warnings`), and `2` for usage errors.

## Architecture and configuration

```text
src/
  rules.ts    rule catalog, readers for ports, volumes and environment in short and long form
  audit.ts    auditText, auditFile, auditPaths, compose file discovery
  format.ts   text, json and github output
  cli.ts      argument parsing and exit codes
```

YAML anchors, aliases and `<<` merge keys are resolved, so a rule satisfied by a shared block counts for every service that merges it. The only runtime dependency is [`yaml`](https://www.npmjs.com/package/yaml).

### Rules

| Rule | Severity | Checks |
| --- | --- | --- |
| `privileged` | error | No service runs with privileged: true |
| `docker-socket` | error | The Docker socket is not mounted into a container |
| `dangerous-capability` | error | cap_add does not grant ALL, SYS_ADMIN, NET_ADMIN, SYS_PTRACE or SYS_MODULE |
| `host-namespace` | warning | No service shares the host network, PID or IPC namespace |
| `sensitive-host-path` | error | Bind mounts do not expose /, /etc, /root, /proc, /sys, /boot or /var/lib/docker |
| `plaintext-secret` | error | Secret-looking environment variables are not hard-coded |
| `image-tag` | warning | Images are pinned to a tag other than latest, or to a digest |
| `missing-healthcheck` | warning | Every service defines an enabled healthcheck |
| `depends-on-health` | warning | depends_on waits for service_healthy when the dependency has a healthcheck |
| `restart-policy` | warning | Every service sets restart or deploy.restart_policy |
| `memory-limit` | warning | Every service has a memory limit |
| `exposed-port` | warning | Database and admin ports are not published on every interface |
| `anonymous-volume` | warning | Volumes are named or bind-mounted, never anonymous |
| `undeclared-volume` | error | Named volumes are declared in the top-level volumes section |
| `no-new-privileges` | warning | security_opt contains no-new-privileges:true |

`yaml-syntax` and `no-services` are reported as errors when the file cannot be audited at all.

### Options

| Option | Effect |
| --- | --- |
| `-f, --format <kind>` | `text` (default), `json` or `github` |
| `-d, --disable <rule>` | Skip a rule; repeatable |
| `--max-warnings <n>` | Exit 1 when there are more than `n` warnings |
| `--rules` | List the rules |

### Library

```ts
import { auditText } from "owl-compose-doctor";

const result = auditText(yamlSource, { file: "compose.yaml", disable: ["memory-limit"] });
console.log(result.errorCount, result.diagnostics);
```

### Development

```bash
npm install
npm run lint
npm test
```

## License

MIT, see [LICENSE](LICENSE).
