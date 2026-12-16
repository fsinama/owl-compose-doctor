import type { AuditResult } from "./types.ts";

export type OutputFormat = "text" | "json" | "github";

function totals(results: AuditResult[]): { errors: number; warnings: number } {
  return results.reduce(
    (acc, r) => ({ errors: acc.errors + r.errorCount, warnings: acc.warnings + r.warningCount }),
    { errors: 0, warnings: 0 },
  );
}

/** Human-readable report grouped by file. */
export function formatText(results: AuditResult[]): string {
  const out: string[] = [];
  for (const result of results) {
    if (result.diagnostics.length === 0) continue;
    out.push(result.file ?? "<input>");
    for (const d of result.diagnostics) {
      const pos = `${d.line}:${d.column}`.padEnd(8);
      const sev = (d.severity === "error" ? "error" : "warning").padEnd(8);
      out.push(`  ${pos}${sev}${d.message}  [${d.ruleId}]`);
    }
    out.push("");
  }
  const { errors, warnings } = totals(results);
  const files = results.length;
  out.push(
    errors + warnings === 0
      ? `${files} file${files === 1 ? "" : "s"} checked, no problems found`
      : `${files} file${files === 1 ? "" : "s"} checked: ${errors} error${errors === 1 ? "" : "s"}, ${warnings} warning${warnings === 1 ? "" : "s"}`,
  );
  return `${out.join("\n")}\n`;
}

/** Machine-readable report. */
export function formatJson(results: AuditResult[]): string {
  const { errors, warnings } = totals(results);
  return `${JSON.stringify({ errorCount: errors, warningCount: warnings, results }, null, 2)}\n`;
}

function escapeData(value: string): string {
  return value.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}

function escapeProperty(value: string): string {
  return escapeData(value).replace(/:/g, "%3A").replace(/,/g, "%2C");
}

/** GitHub Actions workflow commands that annotate pull request diffs. */
export function formatGithub(results: AuditResult[]): string {
  const out: string[] = [];
  for (const result of results) {
    for (const d of result.diagnostics) {
      const kind = d.severity === "error" ? "error" : "warning";
      const file = escapeProperty(result.file ?? "");
      out.push(
        `::${kind} file=${file},line=${d.line},col=${d.column},title=${escapeProperty(d.ruleId)}::${escapeData(d.message)}`,
      );
    }
  }
  return out.length ? `${out.join("\n")}\n` : "";
}

export function format(results: AuditResult[], kind: OutputFormat): string {
  if (kind === "json") return formatJson(results);
  if (kind === "github") return formatGithub(results);
  return formatText(results);
}
