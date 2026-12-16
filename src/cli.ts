import { relative, resolve } from "node:path";
import { parseArgs } from "node:util";
import { auditPaths, VERSION } from "./audit.ts";
import { format, type OutputFormat } from "./format.ts";
import { RULES } from "./rules.ts";

const HELP = `Usage: owl-compose-doctor [options] [path...]

Audits docker-compose files. A directory is searched for compose.yaml,
docker-compose.yml and their variants. Default path: the current directory.

Options:
  -f, --format <kind>     text (default), json or github
  -d, --disable <rule>    Skip a rule (repeatable)
      --max-warnings <n>  Exit 1 when there are more than n warnings
      --rules             List the rules
  -h, --help
  -v, --version

Exit codes: 0 no errors, 1 errors found, 2 usage error.
`;

export interface CliIO {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  cwd: string;
}

const defaultIO: CliIO = {
  stdout: (t) => process.stdout.write(t),
  stderr: (t) => process.stderr.write(t),
  cwd: process.cwd(),
};

export function run(argv: string[], io: CliIO = defaultIO): number {
  let parsed: ReturnType<typeof parseArgs>;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        format: { type: "string", short: "f", default: "text" },
        disable: { type: "string", short: "d", multiple: true },
        "max-warnings": { type: "string" },
        rules: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
        version: { type: "boolean", short: "v", default: false },
      },
    });
  } catch (error) {
    io.stderr(`${(error as Error).message}\n`);
    return 2;
  }
  const { values, positionals } = parsed;
  if (values.version) {
    io.stdout(`${VERSION}\n`);
    return 0;
  }
  if (values.help) {
    io.stdout(HELP);
    return 0;
  }
  if (values.rules) {
    for (const rule of RULES)
      io.stdout(`${rule.id.padEnd(22)}${rule.severity.padEnd(9)}${rule.description}\n`);
    return 0;
  }
  const kind = String(values.format);
  if (!["text", "json", "github"].includes(kind)) {
    io.stderr(`Unknown format '${kind}'\n`);
    return 2;
  }
  const disable = (values.disable as string[] | undefined) ?? [];
  const unknown = disable.filter((id) => !RULES.some((rule) => rule.id === id));
  if (unknown.length) {
    io.stderr(`Unknown rule: ${unknown.join(", ")}\n`);
    return 2;
  }
  let maxWarnings = Number.POSITIVE_INFINITY;
  if (values["max-warnings"] !== undefined) {
    maxWarnings = Number(values["max-warnings"]);
    if (!Number.isInteger(maxWarnings) || maxWarnings < 0) {
      io.stderr("--max-warnings must be a non-negative integer\n");
      return 2;
    }
  }
  try {
    const paths = (positionals.length ? positionals : ["."]).map((p) => resolve(io.cwd, p));
    const results = auditPaths(paths, { disable }).map((r) => ({
      ...r,
      file: relative(io.cwd, r.file ?? "") || r.file,
    }));
    if (!results.length) {
      io.stderr("No compose file found\n");
      return 2;
    }
    io.stdout(format(results, kind as OutputFormat));
    const errors = results.reduce((n, r) => n + r.errorCount, 0);
    const warnings = results.reduce((n, r) => n + r.warningCount, 0);
    return errors > 0 || warnings > maxWarnings ? 1 : 0;
  } catch (error) {
    io.stderr(`${(error as Error).message}\n`);
    return 2;
  }
}
