export type Severity = "error" | "warning";

export interface Diagnostic {
  ruleId: string;
  severity: Severity;
  message: string;
  /** Service the finding belongs to, when it is service-scoped. */
  service?: string;
  line: number;
  column: number;
}

export interface AuditResult {
  file?: string;
  diagnostics: Diagnostic[];
  errorCount: number;
  warningCount: number;
}

export interface AuditOptions {
  file?: string;
  /** Rule ids to skip. */
  disable?: string[];
}
