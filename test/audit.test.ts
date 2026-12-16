import assert from "node:assert/strict";
import { join } from "node:path";
import { describe, it } from "node:test";
import { auditFile, auditText, findComposeFiles } from "../src/audit.ts";
import { RULES } from "../src/rules.ts";
import { fixtures } from "./helpers.ts";

const found = (source: string, disable: string[] = []) =>
  auditText(source, { disable }).diagnostics.map((d) => `${d.line}:${d.ruleId}`);

const HARDENED = `    restart: always
    mem_limit: 64m
    security_opt: ["no-new-privileges:true"]
    healthcheck: { test: "true" }
`;

describe("audit", () => {
  it("finds nothing in a hardened file that uses anchors and merges", () => {
    assert.deepEqual(auditFile(join(fixtures, "good", "compose.yaml")).diagnostics, []);
  });

  it("reports every problem of the bad fixture with its line", () => {
    const result = auditFile(join(fixtures, "bad", "docker-compose.yml"));
    assert.deepEqual(
      result.diagnostics.map((d) => `${d.line}:${d.column} ${d.severity} ${d.ruleId}`),
      [
        "2:3 warning memory-limit",
        "2:3 warning no-new-privileges",
        "2:3 warning restart-policy",
        "3:12 warning image-tag",
        "5:9 error plaintext-secret",
        "8:9 warning exposed-port",
        "10:9 warning anonymous-volume",
        "11:9 error undeclared-volume",
        "15:3 warning memory-limit",
        "15:3 warning no-new-privileges",
        "16:12 warning image-tag",
        "17:17 error privileged",
        "18:19 warning host-namespace",
        "19:14 warning restart-policy",
        "21:9 error dangerous-capability",
        "24:9 warning depends-on-health",
        "26:9 error docker-socket",
        "27:9 error sensitive-host-path",
        "29:7 warning missing-healthcheck",
      ],
    );
    assert.equal(result.errorCount, 6);
    assert.equal(result.warningCount, 13);
    assert.match(
      result.diagnostics[4]?.message ?? "",
      /^db: 'POSTGRES_PASSWORD' has a hard-coded value/,
    );
  });

  it("covers every rule in the fixtures", () => {
    const seen = new Set(
      auditFile(join(fixtures, "bad", "docker-compose.yml")).diagnostics.map((d) => d.ruleId),
    );
    assert.deepEqual(
      RULES.map((r) => r.id).filter((id) => !seen.has(id)),
      [],
    );
  });

  it("understands long-form ports, volumes and environment mappings", () => {
    const source = `services:
  cache:
    image: redis:7.4
${HARDENED}    environment:
      API_KEY: abc123
      TOKEN: \${TOKEN}
      MODE: fast
    ports:
      - { target: 6379, published: 6379 }
      - { target: 6379, published: 6380, host_ip: 127.0.0.1 }
      - "[::1]:6381:6379"
    volumes:
      - { type: bind, source: /proc, target: /host/proc }
      - { type: volume, source: missing, target: /data }
      - { type: tmpfs, target: /tmp }
`;
    assert.deepEqual(found(source), [
      "9:plaintext-secret",
      "13:exposed-port",
      "17:sensitive-host-path",
      "18:undeclared-volume",
    ]);
  });

  it("accepts a memory limit and restart policy under deploy", () => {
    const source = `services:
  web:
    image: nginx:1.27
    security_opt: ["no-new-privileges:true"]
    healthcheck: { test: "true" }
    deploy:
      restart_policy: { condition: on-failure }
      resources: { limits: { memory: 128M } }
`;
    assert.deepEqual(found(source), []);
  });

  it("skips disabled rules", () => {
    const source = "services:\n  web:\n    image: nginx\n";
    assert.deepEqual(found(source, ["image-tag", "memory-limit", "no-new-privileges"]), [
      "2:missing-healthcheck",
      "2:restart-policy",
    ]);
  });

  it("reports YAML errors and files without services", () => {
    assert.deepEqual(
      found("services:\n  web: [unclosed\n").map((s) => s.split(":")[1]),
      ["yaml-syntax"],
    );
    assert.deepEqual(found("version: '3'\n"), ["1:no-services"]);
  });

  it("finds compose files in directories", () => {
    assert.deepEqual(
      findComposeFiles([fixtures]).map((f) => f.slice(fixtures.length + 1)),
      ["bad/docker-compose.yml", "good/compose.yaml"],
    );
  });
});
