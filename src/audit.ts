import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { isMap, isScalar, LineCounter, type Node, parseDocument } from "yaml";
import { get, RULES, useDocument } from "./rules.ts";
import type { AuditOptions, AuditResult, Diagnostic } from "./types.ts";

export const VERSION = "0.1.0";

const COMPOSE_FILE = /^(docker-)?compose(\.[\w-]+)?\.ya?ml$/;

function finish(file: string | undefined, diagnostics: Diagnostic[]): AuditResult {
  diagnostics.sort(
    (a, b) => a.line - b.line || a.column - b.column || a.ruleId.localeCompare(b.ruleId),
  );
  const errorCount = diagnostics.filter((d) => d.severity === "error").length;
  const result: AuditResult = {
    diagnostics,
    errorCount,
    warningCount: diagnostics.length - errorCount,
  };
  if (file !== undefined) result.file = file;
  return result;
}

/** Audits the text of one compose file. */
export function auditText(source: string, options: AuditOptions = {}): AuditResult {
  const lineCounter = new LineCounter();
  const doc = parseDocument(source, { lineCounter, merge: true });
  const diagnostics: Diagnostic[] = [];
  const disabled = new Set(options.disable ?? []);

  for (const error of doc.errors) {
    const pos = error.linePos?.[0] ?? { line: 1, col: 1 };
    diagnostics.push({
      ruleId: "yaml-syntax",
      severity: "error",
      message: error.message.split("\n")[0] ?? "invalid YAML",
      line: pos.line,
      column: pos.col,
    });
  }
  if (doc.errors.length) return finish(options.file, diagnostics);

  const root = doc.contents;
  const services = isMap(root) ? root.get("services", true) : undefined;
  if (!isMap(services)) {
    diagnostics.push({
      ruleId: "no-services",
      severity: "error",
      message: "the file has no 'services' mapping",
      line: 1,
      column: 1,
    });
    return finish(options.file, diagnostics);
  }
  const volumes = isMap(root) ? root.get("volumes", true) : undefined;
  const declaredVolumes = new Set<string>();
  if (isMap(volumes))
    for (const pair of volumes.items)
      if (isScalar(pair.key)) declaredVolumes.add(String(pair.key.value));

  useDocument(doc);
  const entries: Array<{
    name: string;
    key: Node;
    service: Parameters<(typeof RULES)[0]["check"]>[0]["service"];
  }> = [];
  const healthchecked = new Set<string>();
  for (const pair of services.items) {
    if (!isScalar(pair.key) || !isMap(pair.value)) continue;
    const name = String(pair.key.value);
    entries.push({ name, key: pair.key as Node, service: pair.value });
    if (isMap(get(pair.value, "healthcheck"))) healthchecked.add(name);
  }

  for (const { name, key, service } of entries) {
    for (const rule of RULES) {
      if (disabled.has(rule.id)) continue;
      rule.check({
        name,
        service,
        declaredVolumes,
        healthchecked,
        report(node, message) {
          const target = node === service || !node?.range ? key : node;
          const pos = lineCounter.linePos(target.range?.[0] ?? 0);
          diagnostics.push({
            ruleId: rule.id,
            severity: rule.severity,
            message: `${name}: ${message}`,
            service: name,
            line: pos.line,
            column: pos.col,
          });
        },
      });
    }
  }
  useDocument(undefined);
  return finish(options.file, diagnostics);
}

export function auditFile(file: string, options: AuditOptions = {}): AuditResult {
  return auditText(readFileSync(file, "utf8"), { ...options, file });
}

/** Expands directories to the compose files they contain (not recursive into node_modules or .git). */
export function findComposeFiles(paths: string[]): string[] {
  const out: string[] = [];
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    )) {
      if (entry.isDirectory()) {
        if (entry.name !== "node_modules" && !entry.name.startsWith("."))
          walk(join(dir, entry.name));
      } else if (COMPOSE_FILE.test(entry.name)) out.push(join(dir, entry.name));
    }
  };
  for (const path of paths) {
    if (statSync(path).isDirectory()) walk(path);
    else out.push(path);
  }
  return out;
}

export function auditPaths(paths: string[], options: AuditOptions = {}): AuditResult[] {
  return findComposeFiles(paths).map((file) => auditFile(file, options));
}
