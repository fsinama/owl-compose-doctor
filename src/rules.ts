import { type Document, isAlias, isMap, isScalar, isSeq, type Node, type YAMLMap } from "yaml";
import type { Severity } from "./types.ts";

export interface RuleContext {
  name: string;
  service: YAMLMap;
  /** Top-level `volumes` keys. */
  declaredVolumes: Set<string>;
  /** Services that define a healthcheck. */
  healthchecked: Set<string>;
  report: (node: Node | null | undefined, message: string) => void;
}

export interface Rule {
  id: string;
  severity: Severity;
  description: string;
  check: (ctx: RuleContext) => void;
}

const DANGEROUS_CAPS = new Set(["ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE"]);
const SENSITIVE_PORTS = new Map<number, string>([
  [2375, "Docker API"],
  [3306, "MySQL"],
  [5432, "PostgreSQL"],
  [6379, "Redis"],
  [9200, "Elasticsearch"],
  [11211, "Memcached"],
  [27017, "MongoDB"],
]);
const SENSITIVE_HOST_PATHS = ["/", "/etc", "/root", "/proc", "/sys", "/var/lib/docker", "/boot"];
const SECRET_KEY = /(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_KEY|ACCESS_KEY)/i;

let activeDocument: Document | undefined;

/** Sets the document used to resolve `<<` merge keys and aliases. */
export function useDocument(doc: Document | undefined): void {
  activeDocument = doc;
}

function resolved(node: unknown): Node | undefined {
  if (isAlias(node))
    return activeDocument ? (node.resolve(activeDocument) as Node | undefined) : undefined;
  return node as Node | undefined;
}

/** Reads a key of a mapping, following aliases and `<<` merge keys. */
export function get(map: YAMLMap, key: string): Node | undefined {
  const direct = map.get(key, true);
  if (direct !== undefined) return resolved(direct);
  for (const pair of map.items) {
    if (!isScalar(pair.key) || !/^(<<|Symbol\(<<\))$/.test(String(pair.key.value))) continue;
    const value = resolved(pair.value);
    const sources = isSeq(value) ? value.items.map(resolved) : [value];
    for (const source of sources) {
      if (!isMap(source)) continue;
      const found = get(source, key);
      if (found !== undefined) return found;
    }
  }
  return undefined;
}

function text(node: Node | null | undefined): string | undefined {
  return isScalar(node) && node.value !== null && node.value !== undefined
    ? String(node.value)
    : undefined;
}

function items(node: Node | null | undefined): Node[] {
  return isSeq(node) ? node.items.map((item) => resolved(item) as Node) : [];
}

interface Mount {
  node: Node;
  type: "bind" | "volume" | "tmpfs" | "anonymous";
  source?: string;
  target?: string;
}

function mounts(service: YAMLMap): Mount[] {
  const out: Mount[] = [];
  for (const node of items(get(service, "volumes"))) {
    if (isMap(node)) {
      const type = text(get(node, "type")) ?? "volume";
      const source = text(get(node, "source"));
      const target = text(get(node, "target"));
      if (type === "bind") out.push({ node, type: "bind", source, target });
      else if (type === "tmpfs") out.push({ node, type: "tmpfs", target });
      else out.push({ node, type: source ? "volume" : "anonymous", source, target });
      continue;
    }
    const value = text(node);
    if (value === undefined) continue;
    const parts = value.split(":");
    if (parts.length === 1) out.push({ node, type: "anonymous", target: parts[0] });
    else {
      const source = parts[0] ?? "";
      const bind = /^[./~$]/.test(source) || /^[A-Za-z]$/.test(source);
      out.push({ node, type: bind ? "bind" : "volume", source, target: parts[1] });
    }
  }
  return out;
}

interface Port {
  node: Node;
  host?: string;
  published?: number;
  container?: number;
}

function ports(service: YAMLMap): Port[] {
  const out: Port[] = [];
  for (const node of items(get(service, "ports"))) {
    if (isMap(node)) {
      const published = Number(text(get(node, "published")));
      out.push({
        node,
        host: text(get(node, "host_ip")),
        published: Number.isFinite(published) ? published : undefined,
        container: Number(text(get(node, "target"))),
      });
      continue;
    }
    const value = text(node);
    if (value === undefined) continue;
    const parts = value.replace(/\/(tcp|udp)$/, "").split(":");
    const container = Number(parts.at(-1));
    if (parts.length === 1) out.push({ node, container });
    else if (parts.length === 2) out.push({ node, published: Number(parts[0]), container });
    else
      out.push({
        node,
        host: parts.slice(0, -2).join(":"),
        published: Number(parts.at(-2)),
        container,
      });
  }
  return out;
}

function environment(service: YAMLMap): Array<{ node: Node; key: string; value?: string }> {
  const env = get(service, "environment");
  const out: Array<{ node: Node; key: string; value?: string }> = [];
  if (isMap(env)) {
    for (const pair of env.items) {
      const key = text(pair.key as Node);
      if (key)
        out.push({ node: (pair.value ?? pair.key) as Node, key, value: text(pair.value as Node) });
    }
  }
  for (const node of items(env)) {
    const value = text(node);
    if (value === undefined) continue;
    const at = value.indexOf("=");
    out.push(
      at === -1
        ? { node, key: value }
        : { node, key: value.slice(0, at), value: value.slice(at + 1) },
    );
  }
  return out;
}

function hasMemoryLimit(service: YAMLMap): boolean {
  if (get(service, "mem_limit")) return true;
  const deploy = get(service, "deploy");
  const resources = isMap(deploy) ? get(deploy, "resources") : undefined;
  const limits = isMap(resources) ? get(resources, "limits") : undefined;
  return isMap(limits) && get(limits, "memory") !== undefined;
}

export const RULES: Rule[] = [
  {
    id: "privileged",
    severity: "error",
    description: "No service runs with privileged: true",
    check({ service, report }) {
      const node = get(service, "privileged");
      if (text(node) === "true")
        report(node, "privileged mode gives the container full host access");
    },
  },
  {
    id: "docker-socket",
    severity: "error",
    description: "The Docker socket is not mounted into a container",
    check({ service, report }) {
      for (const m of mounts(service)) {
        if (m.source?.endsWith("docker.sock"))
          report(m.node, "mounting the Docker socket gives root on the host; use a socket proxy");
      }
    },
  },
  {
    id: "dangerous-capability",
    severity: "error",
    description: "cap_add does not grant ALL, SYS_ADMIN, NET_ADMIN, SYS_PTRACE or SYS_MODULE",
    check({ service, report }) {
      for (const node of items(get(service, "cap_add"))) {
        const cap = (text(node) ?? "").toUpperCase().replace(/^CAP_/, "");
        if (DANGEROUS_CAPS.has(cap))
          report(node, `capability ${cap} is rarely needed and widens the attack surface`);
      }
    },
  },
  {
    id: "host-namespace",
    severity: "warning",
    description: "No service shares the host network, PID or IPC namespace",
    check({ service, report }) {
      for (const key of ["network_mode", "pid", "ipc"]) {
        const node = get(service, key);
        if (text(node) === "host")
          report(node, `${key}: host removes the isolation of this namespace`);
      }
    },
  },
  {
    id: "sensitive-host-path",
    severity: "error",
    description: "Bind mounts do not expose /, /etc, /root, /proc, /sys, /boot or /var/lib/docker",
    check({ service, report }) {
      for (const m of mounts(service)) {
        if (m.type !== "bind" || !m.source) continue;
        const source = m.source.length > 1 ? m.source.replace(/\/+$/, "") : m.source;
        if (SENSITIVE_HOST_PATHS.includes(source))
          report(m.node, `bind mount of host path '${source}' exposes sensitive host files`);
      }
    },
  },
  {
    id: "plaintext-secret",
    severity: "error",
    description: "Secret-looking environment variables are not hard-coded",
    check({ service, report }) {
      for (const e of environment(service)) {
        if (!SECRET_KEY.test(e.key) || /_FILE$/i.test(e.key)) continue;
        if (!e.value || e.value.includes("${")) continue;
        report(
          e.node,
          `'${e.key}' has a hard-coded value; use \${${e.key}}, an env_file or a secret`,
        );
      }
    },
  },
  {
    id: "image-tag",
    severity: "warning",
    description: "Images are pinned to a tag other than latest, or to a digest",
    check({ service, report }) {
      const node = get(service, "image");
      const image = text(node);
      if (!image || image.includes("@sha256:") || image.includes("${")) return;
      const last = image.split("/").at(-1) ?? "";
      const tag = last.includes(":") ? last.split(":")[1] : undefined;
      if (!tag) report(node, `image '${image}' has no tag and resolves to latest`);
      else if (tag === "latest") report(node, `image '${image}' uses the mutable tag latest`);
    },
  },
  {
    id: "missing-healthcheck",
    severity: "warning",
    description: "Every service defines an enabled healthcheck",
    check({ service, report }) {
      const node = get(service, "healthcheck");
      if (!isMap(node)) {
        report(service, "no healthcheck: Docker cannot tell a hung container from a healthy one");
        return;
      }
      const test = get(node, "test");
      const none = items(test).length ? text(items(test)[0]) === "NONE" : text(test) === "NONE";
      if (text(get(node, "disable")) === "true" || none) report(node, "healthcheck is disabled");
    },
  },
  {
    id: "depends-on-health",
    severity: "warning",
    description: "depends_on waits for service_healthy when the dependency has a healthcheck",
    check({ service, healthchecked, report }) {
      const node = get(service, "depends_on");
      for (const item of items(node)) {
        const dep = text(item);
        if (dep && healthchecked.has(dep))
          report(item, `depends on '${dep}' without condition: service_healthy`);
      }
      if (!isMap(node)) return;
      for (const pair of node.items) {
        const dep = text(pair.key as Node);
        const condition = isMap(pair.value) ? text(get(pair.value, "condition")) : undefined;
        if (dep && healthchecked.has(dep) && condition !== "service_healthy")
          report(pair.key as Node, `depends on '${dep}' without condition: service_healthy`);
      }
    },
  },
  {
    id: "restart-policy",
    severity: "warning",
    description: "Every service sets restart or deploy.restart_policy",
    check({ service, report }) {
      const deploy = get(service, "deploy");
      const policy = isMap(deploy) ? get(deploy, "restart_policy") : undefined;
      const restart = text(get(service, "restart"));
      if (policy) return;
      if (!restart)
        report(service, "no restart policy: the service stays down after a crash or reboot");
      else if (restart === "no")
        report(get(service, "restart"), "restart: no keeps the service down after a crash");
    },
  },
  {
    id: "memory-limit",
    severity: "warning",
    description: "Every service has a memory limit",
    check({ service, report }) {
      if (!hasMemoryLimit(service))
        report(service, "no memory limit: one leaking container can exhaust the host");
    },
  },
  {
    id: "exposed-port",
    severity: "warning",
    description: "Database and admin ports are not published on every interface",
    check({ service, report }) {
      for (const p of ports(service)) {
        const label = p.container !== undefined ? SENSITIVE_PORTS.get(p.container) : undefined;
        if (!label || p.published === undefined) continue;
        if (p.host && p.host !== "0.0.0.0" && p.host !== "::" && p.host !== "[::]") continue;
        report(
          p.node,
          `${label} port ${p.container} is published on all interfaces; bind it to 127.0.0.1 or drop it`,
        );
      }
    },
  },
  {
    id: "anonymous-volume",
    severity: "warning",
    description: "Volumes are named or bind-mounted, never anonymous",
    check({ service, report }) {
      for (const m of mounts(service)) {
        if (m.type === "anonymous")
          report(
            m.node,
            `anonymous volume for '${m.target}' is hard to back up and is orphaned on recreate`,
          );
      }
    },
  },
  {
    id: "undeclared-volume",
    severity: "error",
    description: "Named volumes are declared in the top-level volumes section",
    check({ service, declaredVolumes, report }) {
      for (const m of mounts(service)) {
        if (m.type === "volume" && m.source && !declaredVolumes.has(m.source))
          report(m.node, `named volume '${m.source}' is not declared under top-level volumes`);
      }
    },
  },
  {
    id: "no-new-privileges",
    severity: "warning",
    description: "security_opt contains no-new-privileges:true",
    check({ service, report }) {
      const set = items(get(service, "security_opt")).some((n) =>
        /^no-new-privileges(:true|=true)?$/.test(text(n) ?? ""),
      );
      if (!set) report(service, "security_opt lacks no-new-privileges:true");
    },
  },
];
