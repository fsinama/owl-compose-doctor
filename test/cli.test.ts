import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { run } from "../src/cli.ts";
import { fixtures } from "./helpers.ts";

function cli(argv: string[]) {
  let stdout = "";
  let stderr = "";
  const code = run(argv, {
    stdout: (t) => {
      stdout += t;
    },
    stderr: (t) => {
      stderr += t;
    },
    cwd: fixtures,
  });
  return { code, stdout, stderr };
}

describe("cli", () => {
  it("exits 0 on a clean file", () => {
    const r = cli(["good"]);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, "1 file checked, no problems found\n");
  });

  it("prints a text report and exits 1 on errors", () => {
    const r = cli([]);
    assert.equal(r.code, 1);
    assert.match(r.stdout, /^bad\/docker-compose\.yml\n {2}2:3 {5}warning db: no memory limit/);
    assert.match(
      r.stdout,
      /17:17 {3}error {3}agent: privileged mode gives the container full host access {2}\[privileged\]/,
    );
    assert.match(r.stdout, /2 files checked: 6 errors, 13 warnings\n$/);
  });

  it("prints json and github formats", () => {
    const json = JSON.parse(cli(["-f", "json", "bad"]).stdout);
    assert.equal(json.errorCount, 6);
    assert.equal(json.results[0].diagnostics[0].service, "db");
    const github = cli(["--format", "github", "bad"]).stdout;
    assert.match(
      github,
      /^::warning file=bad\/docker-compose.yml,line=2,col=3,title=memory-limit::db%3A|^::warning file=bad\/docker-compose.yml,line=2,col=3,title=memory-limit::db: /,
    );
  });

  it("applies --disable and --max-warnings", () => {
    const errors = [
      "privileged",
      "docker-socket",
      "dangerous-capability",
      "sensitive-host-path",
      "plaintext-secret",
      "undeclared-volume",
    ];
    const args = errors.flatMap((id) => ["-d", id]);
    assert.equal(cli([...args, "bad"]).code, 0);
    assert.equal(cli([...args, "--max-warnings", "12", "bad"]).code, 1);
    assert.equal(cli([...args, "--max-warnings", "13", "bad"]).code, 0);
  });

  it("lists rules and rejects bad usage", () => {
    assert.match(
      cli(["--rules"]).stdout,
      /^privileged {12}error {4}No service runs with privileged: true\n/,
    );
    assert.equal(cli(["-f", "xml"]).code, 2);
    assert.equal(cli(["-d", "nope"]).code, 2);
    assert.equal(cli(["--max-warnings", "x"]).code, 2);
    assert.equal(cli(["missing-dir"]).code, 2);
  });
});
