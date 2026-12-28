import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { acceptsInstallers, installCommand, codeCommand, type EnrollmentConfig } from "../dashboard/src/lib/installer-files";
import { adminRejectionFix, adminRejectionFixes } from "../dashboard/src/lib/admin-request";
import {
  defaultMarketFor, formatPartPriceError, partPriceErrorFixes, partPriceReadinessFixes,
  readPartPriceError, readPartPriceStatus,
} from "../dashboard/src/lib/part-prices";
import { formatHardwareLabel, formatHardwareName } from "../dashboard/src/lib/format";

const config: EnrollmentConfig = {
  schema_version: "device-audit.enrollment-config.v1",
  deployment_id: "test",
  installer_id: "0123456789abcdef0123456789abcdef",
  origins: ["https://controller.example"],
  ca_pem: null,
  device_prefix: "test",
  installer_key: "ab".repeat(32),
  expires_at: "2027-01-01T00:00:00Z",
};

// The controller renders the script (internal/controller/onboard); build its
// renderer once and run the same code here. The build runs at load, outside
// any test's timeout, because a cold Go cache takes longer than one test may.
const repoRoot = join(import.meta.dir, "../../..");
const renderer = join(mkdtempSync(join(tmpdir(), "device-audit-onboard-render-")), "onboard-script");
const build = Bun.spawnSync(["go", "build", "-o", renderer, "./tools/onboard-script"], { cwd: repoRoot });
if (build.exitCode !== 0) throw new Error(`go build ./tools/onboard-script failed: ${build.stderr.toString()}`);
// The real agent writes the systemd units, also in place of the fake agent.
const realAgent = join(renderer, "../endpoint-agent");
const agentBuild = Bun.spawnSync(["go", "build", "-o", realAgent, "./apps/endpoint-agent"], { cwd: repoRoot });
if (agentBuild.exitCode !== 0) throw new Error(`go build ./apps/endpoint-agent failed: ${agentBuild.stderr.toString()}`);
function linuxScript(value: EnrollmentConfig, label: string, agentDir?: string) {
  const result = Bun.spawnSync([renderer, "-label", label, ...(agentDir ? ["-agent-dir", agentDir] : [])], { stdin: Buffer.from(JSON.stringify(value)) });
  if (result.exitCode !== 0) throw new Error(result.stderr.toString());
  return result.stdout.toString();
}

async function fixture(run: (root: string, script: string, archive: string, sha: string, env: Record<string, string>) => void | Promise<void>,
  options: { controllerAgent?: boolean } = {}) {
  const root = mkdtempSync(join(tmpdir(), "device-audit-installer-test-"));
  try {
    const bin = join(root, "commands");
    mkdirSync(bin);
    // FAKE_USER=1000 runs the script as a normal user; the fake sudo grants root.
    // The service user exists once useradd ran, and has the test's own IDs, so
    // the script's real chown, chgrp and install calls work without root.
    writeFileSync(join(bin, "id"), `#!/bin/sh
case "$*" in
  "-u device-audit"|"-g device-audit") [ -f "${root}/useradd" ] || exit 1; exec ${Bun.which("id")} "$1" ;;
esac
echo "\${FAKE_USER:-0}"
`, { mode: 0o755 });
    // No test may reach the systemd of the machine it runs on.
    writeFileSync(join(bin, "systemctl"), `#!/bin/sh\necho "$*" >> "${root}/systemctl"\nexit 1\n`, { mode: 0o755 });
    writeFileSync(join(bin, "useradd"), `#!/bin/sh\necho "$*" >> "${root}/useradd"\n`, { mode: 0o755 });
    writeFileSync(join(bin, "userdel"), `#!/bin/sh\necho "$*" >> "${root}/userdel"\nrm -f "${root}/useradd"\n`, { mode: 0o755 });
    writeFileSync(join(bin, "runuser"), `#!/bin/sh
echo "$*" >> "${root}/runuser"
[ "$1 $2 $3" = "-u device-audit --" ] || exit 1
shift 3
exec "$@"
`, { mode: 0o755 });
    writeFileSync(join(bin, "sudo"), '#!/bin/sh\necho "$*" >> "$MOCK_SUDO"\nFAKE_USER=0 exec "$@"\n', { mode: 0o755 });
    writeFileSync(join(bin, "uname"), '#!/bin/sh\ncase "$1" in -s) echo Darwin;; -m) echo arm64;; esac\n', { mode: 0o755 });
    writeFileSync(join(bin, "curl"), '#!/bin/sh\necho attempted >> "$MOCK_DOWNLOADS"\nexit 22\n', { mode: 0o755 });
    // The fake agent refuses the ID "taken" the way the controller does, and
    // otherwise logs the assigned name like the real agent.
    writeFileSync(join(root, "endpoint-agent"), `#!/bin/sh
[ "$1" != --install-units ] || exec ${realAgent} "$@"
state="$3"
case " $* " in
  *" --name-suffix taken "*) echo "endpoint identity operation failed: HTTP 409: device name taken. Choose another ID or leave it blank for automatic numbering." >&2; exit 1 ;;
esac
mkdir -p "$state"
echo fixture > "$state/admission.json"
printf '%s\\n' "$@" > "$state/args"
name=001
previous=
for arg in "$@"; do
  [ "$previous" = --name-suffix ] && name="$arg"
  previous="$arg"
done
echo "Enrolled as test-$name" >&2
echo '{"device_id":"test-device"}'
`, { mode: 0o755 });
    const asset = "device-audit-endpoint-agent-v1.0.3-darwin-arm64.tar.gz";
    const archive = join(root, asset);
    expect(Bun.spawnSync(["tar", "-czf", archive, "-C", root, "endpoint-agent"]).exitCode).toBe(0);
    const sha = join(root, "SHA256SUMS");
    writeFileSync(sha, `${createHash("sha256").update(readFileSync(archive)).digest("hex")}  ${asset}\n`);
    let agentDir: string | undefined;
    if (options.controllerAgent) {
      // The controller serves this fake agent for the fake Darwin arm64 host.
      agentDir = join(root, "served");
      mkdirSync(agentDir);
      writeFileSync(join(agentDir, "endpoint-agent-darwin-arm64"), readFileSync(join(root, "endpoint-agent")));
    }
    const script = join(root, "onboard.sh");
    writeFileSync(script, linuxScript(config, "Test", agentDir)
      .replace('bin_dir="/usr/local/bin"', `bin_dir="${root}/installed"`));
    await run(root, script, archive, sha, {
      PATH: `${bin}:${process.env.PATH}`,
      MOCK_DOWNLOADS: join(root, "downloads"),
      MOCK_SUDO: join(root, "sudo-calls"),
      TMPDIR: root,
      DEVICE_AUDIT_STATE_ROOT: join(root, "state"),
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test("installs and enrolls from a verified local archive without a GitHub request", () => {
  return fixture((root, script, archive, sha, env) => {
    const result = Bun.spawnSync(["sh", script, "--archive", archive, sha], { env });
    expect(result.stderr.toString()).toContain("device ID: test-device");
    expect(result.stderr.toString()).toContain("next number");
    expect(result.stderr.toString()).not.toContain("Name this device");
    expect(result.exitCode).toBe(0);
    expect(existsSync(join(root, "installed/endpoint-agent"))).toBe(true);
    expect(existsSync(join(root, "state/identity/admission.json"))).toBe(true);
    expect(existsSync(join(root, "state/identity/derp-region.json"))).toBe(false);
    expect(existsSync(env.MOCK_DOWNLOADS)).toBe(false);
  });
});

test("passes a custom ID to enrollment only once, including for an offline archive", () => {
  return fixture((root, script, archive, sha, env) => {
    const args = join(root, "state/identity/args");
    const command = ["sh", script, "--name-suffix", "front-desk", "--archive", archive, sha];
    const first = Bun.spawnSync(command, { env });
    expect(first.exitCode).toBe(0);
    expect(first.stderr.toString()).toContain("test-front-desk");
    expect(readFileSync(args, "utf8")).toEndWith("--name-suffix\nfront-desk\n");
    const again = Bun.spawnSync(command, { env });
    expect(again.exitCode).toBe(0);
    expect(again.stderr.toString()).toContain("already enrolled");
    expect(readFileSync(args, "utf8")).not.toContain("--name-suffix");
  });
});

test("rejects unsafe prefixes and incorrect custom IDs before download or installation", () => {
  expect(() => linuxScript({ ...config, device_prefix: "a'bad" }, "Test")).toThrow("invalid enrollment config");
  expect(linuxScript(config, "Lab\nrm -rf /")).toContain("# Device Audit onboarding: Lab rm -rf /\n");
  return fixture((root, script, _archive, _sha, env) => {
    for (const suffix of ["", " ", "1-", "-1", "a b", "a_b", "a".repeat(32), "$(id)"]) {
      const result = Bun.spawnSync(["sh", script, "--name-suffix", suffix], { env });
      expect(result.exitCode).not.toBe(0);
      expect(result.stderr.toString()).toContain("1 to 31");
    }
    expect(existsSync(env.MOCK_DOWNLOADS)).toBe(false);
    expect(existsSync(join(root, "installed"))).toBe(false);
  });
});

test.each([
  ["file", "-bad\n  Cart-7 \n", "cart-7"],
  ["file", "taken\nrack-9\n", "rack-9"],
  ["pipe", "rack-2\n", "rack-2"],
  ["pipe-user", "rack-3\n", "rack-3"],
  ["file", "\n", ""],
  ["automatic", "", ""],
])("chooses a name in a terminal (%s, input %j)", (mode, input, suffix) => {
  return fixture(async (root, script, _archive, _sha, env) => {
    const agent = join(root, "endpoint-agent");
    const command = mode.startsWith("pipe")
      ? ["sh", "-c", 'cat "$1" | sh -s -- "$2"', "sh", script, agent]
      : ["sh", script, ...(mode === "automatic" ? ["--automatic"] : []), agent];
    let output = "";
    const proc = Bun.spawn(command, {
      env: mode === "pipe-user" ? { ...env, FAKE_USER: "1000" } : env, timeout: 3000,
      terminal: { data(_term, bytes) { output += bytes.toString(); } },
    });
    try {
      if (input) proc.terminal.write(input);
      expect(await proc.exited).toBe(0);
      if (mode === "automatic") {
        expect(output).not.toContain("Name this device");
      } else {
        expect(output).toContain("Device name    test-");
        expect(output).toContain("test-001");
      }
      if (input.includes("-bad")) expect(output).toContain("1 to 31");
      if (input.includes("taken")) expect(output).toContain("test-taken is already used by another device");
      if (mode === "pipe-user") expect(readFileSync(env.MOCK_SUDO, "utf8")).toStartWith(`env DEVICE_AUDIT_STATE_ROOT=${env.DEVICE_AUDIT_STATE_ROOT} sh `);
      expect(output).toContain(`device name: test-${suffix || "001"}`);
      const args = readFileSync(join(root, "state/identity/args"), "utf8");
      if (suffix) expect(args).toEndWith(`--name-suffix\n${suffix}\n`);
      else expect(args).not.toContain("--name-suffix");
    } finally {
      proc.terminal.close();
    }
  });
});

test("names the fix when a name passed without a terminal is taken", () => {
  return fixture((root, script, _archive, _sha, env) => {
    const result = Bun.spawnSync(["sh", script, "--name-suffix", "TAKEN", join(root, "endpoint-agent")], { env });
    expect(result.exitCode).not.toBe(0);
    expect(result.stderr.toString()).toContain("test-taken is already used by another device. Rerun with --name-suffix <another-id> or --automatic");
  });
});

test("reruns itself through sudo for a normal user and removes its private copy", () => {
  return fixture((root, script, archive, sha, env) => {
    const result = Bun.spawnSync(["sh", script, "--archive", archive, sha], { env: { ...env, FAKE_USER: "1000", DEVICE_AUDIT_RELEASE_TAG: "v1.0.3" } });
    expect(result.stderr.toString()).toContain("needs root; asking sudo");
    expect(result.exitCode).toBe(0);
    // sudo resets the environment, so the script passes its settings explicitly.
    expect(readFileSync(env.MOCK_SUDO, "utf8")).toMatch(/^env DEVICE_AUDIT_RELEASE_TAG=v1\.0\.3 DEVICE_AUDIT_STATE_ROOT=\S+ sh .*device-audit-onboard\.\S+ --archive /);
    expect(existsSync(join(root, "state/identity/admission.json"))).toBe(true);
    expect(Bun.spawnSync(["sh", "-c", `ls "${root}" | grep -c '^device-audit-onboard\\.' || true`]).stdout.toString().trim()).toBe("0");
  });
});

test("installs the agent the controller serves after checking its SHA-256, without GitHub", () => {
  return fixture((root, script, _archive, _sha, env) => {
    // curl writes the served agent for the controller URL and fails anything else.
    writeFileSync(join(root, "commands", "curl"), `#!/bin/sh
echo "$*" >> "$MOCK_DOWNLOADS"
out=
url=
while [ "$#" -gt 0 ]; do
  case "$1" in -o) out="$2"; shift ;; https://*) url="$1" ;; esac
  shift
done
[ "$url" = "https://controller.example/v1/enrollment/agents/endpoint-agent-darwin-arm64" ] || exit 22
cp "$MOCK_SERVED" "$out"
`, { mode: 0o755 });
    const served = join(root, "served/endpoint-agent-darwin-arm64");
    const ok = Bun.spawnSync(["sh", script, "--automatic"], { env: { ...env, MOCK_SERVED: served } });
    expect(ok.stderr.toString()).toContain("downloaded endpoint-agent from https://controller.example (darwin/arm64)");
    expect(ok.exitCode).toBe(0);
    expect(readFileSync(env.MOCK_DOWNLOADS, "utf8")).not.toContain("github.com");
    expect(existsSync(join(root, "installed/endpoint-agent"))).toBe(true);

    // A tampered download is refused and GitHub is tried instead.
    rmSync(join(root, "state"), { recursive: true });
    writeFileSync(join(root, "tampered"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    const bad = Bun.spawnSync(["sh", script, "--automatic"], { env: { ...env, MOCK_SERVED: join(root, "tampered") } });
    expect(bad.stderr.toString()).toContain("did not match its checksum");
    expect(bad.stderr.toString()).toContain("trying GitHub Releases");
    expect(bad.exitCode).not.toBe(0);
    expect(existsSync(join(root, "state/identity/admission.json"))).toBe(false);
  }, { controllerAgent: true });
});

// Runs the console's command in a real sh with a fake curl that records its
// arguments and standard input and serves a script only from `serving`.
function runCommand(command: string, serving: string, script: string, args = " --automatic", curlExit = 0, path = "/v1/enrollment/install.sh") {
  const root = mkdtempSync(join(tmpdir(), "device-audit-command-test-"));
  try {
    const bin = join(root, "bin");
    mkdirSync(bin);
    writeFileSync(join(root, "script"), script);
    writeFileSync(join(bin, "curl"), `#!/bin/sh
printf '%s\n' "$*" >> "${root}/argv"
cat >> "${root}/stdin"
for a; do url="$a"; done
[ "$url" = "${serving}${path}" ] || { echo "curl: (7) refused $url" >&2; exit 7; }
cat "${root}/script"
exit ${curlExit}
`, { mode: 0o755 });
    const result = Bun.spawnSync(["sh", "-c", command + args], { env: { PATH: `${bin}:/usr/bin:/bin` } });
    const read = (name: string) => existsSync(join(root, name)) ? readFileSync(join(root, name), "utf8") : "";
    return { code: result.exitCode, stdout: result.stdout.toString(), stderr: result.stderr.toString(), argv: read("argv"), stdin: read("stdin") };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test("the code command skips addresses that only the controller can reach", () => {
  const command = (...origins: string[]) => codeCommand(origins, "K7QMR-4TXPD");
  for (const local of ["https://localhost:8443", "https://localhost", "https://127.0.0.1:8443", "https://[::1]:8443",
    "https://[0:0:0:0:0:0:0:1]:8443", "https://[::ffff:7f00:1]:8443", "https://[::ffff:127.0.0.1]"]) {
    expect(command(local, "https://audit.example")).toBe("curl -fsSL https://audit.example/i/K7QMR-4TXPD | sh");
    expect(command(local)).toContain(`${local}/i/K7QMR-4TXPD`);
  }
  expect(command("https://[::ffff:a00:1]", "https://audit.example")).toContain("https://[::ffff:a00:1]/i/");
  expect(command("https://localhost.example", "https://audit.example")).toContain("https://localhost.example/i/");
});

test("the code command runs the script, pins a private certificate and refuses unsafe input", () => {
  const origin = "https://audit.example";
  const path = "/i/K7QMR-4TXPD";
  const pin = "A".repeat(43) + "=";
  const ok = runCommand(codeCommand([origin], "K7QMR-4TXPD", pin), origin, "echo installed; exit 3", "", 0, path);
  expect(ok.stdout).toBe("installed\n");
  expect(ok.code).toBe(3);
  expect(ok.argv).toContain(`-fsSLk --pinnedpubkey sha256//${pin}`);
  const automatic = runCommand(codeCommand([origin], "K7QMR-4TXPD"), origin, 'echo "$1"', " -s -- --automatic", 0, path);
  expect(automatic.stdout).toBe("--automatic\n");
  expect(() => codeCommand(["https://x';id;'x"], "K7QMR-4TXPD")).toThrow();
  expect(() => codeCommand([origin], "K7QM;id")).toThrow();
});

test("an onboarding script that stops downloading early installs nothing", () => {
  const source = readFileSync(join(import.meta.dir, "../../../internal/controller/onboard/onboard.sh"), "utf8");
  const root = mkdtempSync(join(tmpdir(), "device-audit-partial-test-"));
  try {
    // Record any attempt to become root or start the installer body.
    for (const name of ["id", "sudo", "sh"]) writeFileSync(join(root, name), `#!/bin/sh\necho ${name} >> "${root}/ran"\n[ ${name} != id ] || echo 0\n`, { mode: 0o755 });
    const run = (script: string) => {
      Bun.spawnSync(["/bin/sh"], { stdin: Buffer.from(script), env: { PATH: `${root}:/usr/bin:/bin:/run/current-system/sw/bin`, TMPDIR: root } });
      return existsSync(join(root, "ran")) ? readFileSync(join(root, "ran"), "utf8") : "";
    };
    const start = source.lastIndexOf("\nstatus=0\n");
    for (const end of [100, source.length >> 2, source.length >> 1, start, source.lastIndexOf('sh "$body"') + 5, source.lastIndexOf("\nfi\n")]) {
      expect(run(source.slice(0, end))).toBe("");
    }
    expect(run(source)).toContain("sh");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("the copied command tries each controller, keeps the key out of process arguments and fails when no script arrives", () => {
  const key = "ab".repeat(32);
  const two = { ...config, origins: ["https://localhost:8443", "https://controller.example"] };
  const pin = "A".repeat(43) + "=";
  const command = installCommand(two, pin);
  expect(command).not.toContain(`Bearer ${key}`);

  // The first origin refuses; the second serves the script, which gets the
  // arguments after the final sh and decides the exit status.
  const ok = runCommand(command, "https://controller.example", 'echo "script ran: $*"; exit 3\n');
  expect(ok.stdout).toBe("script ran: --automatic\n");
  expect(ok.code).toBe(3);
  expect(ok.argv).toContain("https://localhost:8443/v1/enrollment/install.sh");
  expect(ok.argv).toContain(`-k --pinnedpubkey sha256//${pin} -H @-`);
  expect(ok.argv).not.toContain(key);
  expect(ok.stdin).toBe(`Authorization: Bearer ${key}\nAuthorization: Bearer ${key}\n`);

  // No controller serves it: the command fails with curl's status and runs nothing.
  const failed = runCommand(command, "https://elsewhere.example", "echo should-not-run\n");
  expect(failed.code).toBe(7);
  expect(failed.stdout).toBe("");

  // Without a pin there is no -k; an origin that could change shell syntax is left out.
  const hostile = installCommand({ ...config, origins: ["https://controller.example", "https://x';id;'x"] });
  expect(hostile).not.toContain(" -k ");
  expect(hostile).not.toContain("id;");
});

test("rejects a checksum mismatch before installing or enrolling", () => {
  return fixture((root, script, archive, sha, env) => {
    writeFileSync(archive, "corrupt");
    const result = Bun.spawnSync(["sh", script, "--archive", archive, sha], { env });
    expect(result.stderr.toString()).toContain("checksum mismatch");
    expect(result.exitCode).not.toBe(0);
    expect(existsSync(join(root, "installed"))).toBe(false);
    expect(existsSync(join(root, "state"))).toBe(false);
    expect(existsSync(env.MOCK_DOWNLOADS)).toBe(false);
  });
});

test("explains the local archive option when release downloads are unavailable", () => {
  return fixture((root, script, _archive, _sha, env) => {
    const result = Bun.spawnSync(["sh", script], { env: { ...env, DEVICE_AUDIT_RELEASE_TAG: "v1.0.3" } });
    expect(result.stderr.toString()).toContain("--archive <archive> <SHA256SUMS>");
    expect(result.exitCode).not.toBe(0);
    expect(existsSync(env.MOCK_DOWNLOADS)).toBe(true);
    expect(existsSync(join(root, "installed"))).toBe(false);
  });
});

test("piped download failures tell the operator to save a script and run that file", () => {
  return fixture((root, script, _archive, _sha, env) => {
    const result = Bun.spawnSync(["sh"], { stdin: readFileSync(script), env: { ...env, DEVICE_AUDIT_RELEASE_TAG: "v1.0.3" } });
    const message = result.stderr.toString();
    expect(result.exitCode).not.toBe(0);
    expect(message).toContain("save this onboarding script first");
    expect(message).toContain("sh device-audit-onboard-test.sh --archive");
    expect(message).not.toContain("sudo sh sh --archive");
    expect(existsSync(join(root, "installed"))).toBe(false);
  });
});

test("uses a persistent fallback, keeps custom state permissions and accepts a restarted invocation", () => {
  return fixture((root, script, _archive, _sha, env) => {
    const put = (name: string, content: string) =>
      writeFileSync(join(root, "commands", name), "#!/bin/sh\nset -eu\n" + content, { mode: 0o755 });
    put("uname", 'case "$1" in -s) echo Linux;; -m) echo arm64;; esac');
    put("systemd-analyze", 'printf "%s\\n" "$MOCK_ROOT/fallback/units"');
    put("systemctl", [
      'case "$1" in',
      'restart) : > "$MOCK_ROOT/restarted";;',
      'show) if [ ! -f "$MOCK_ROOT/restarted" ]; then echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;',
      'elif [ -f "$MOCK_ROOT/slept" ] && [ "$(wc -l < "$MOCK_ROOT/slept")" -ge 2 ]; then echo cccccccccccccccccccccccccccccccc;',
      'else echo bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; fi;;',
      'esac',
    ].join("\n"));
    put("sleep", 'echo sleep >> "$MOCK_ROOT/slept"');
    put("journalctl", [
      'printf "%s\\n" "$1" >> "$MOCK_ROOT/journal-queries"',
      'case "$1" in',
      '_SYSTEMD_INVOCATION_ID=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|_SYSTEMD_INVOCATION_ID=cccccccccccccccccccccccccccccccc)',
      'echo "telemetry delivered: status=accepted";;',
      'esac',
    ].join("\n"));
    const state = env.DEVICE_AUDIT_STATE_ROOT;
    mkdirSync(state, { mode: 0o751 });
    mkdirSync(join(root, "systemd-running"));
    const agent = join(root, "endpoint-agent");
    const contents = readFileSync(agent, "utf8").replace('echo fixture > "$state/admission.json"',
      'for f in mesh-address controller-mesh.pub controller-ack.pub derp-region.json; do echo fixture > "$state/$f"; done');
    writeFileSync(agent, contents);
    writeFileSync(script, readFileSync(script, "utf8")
      .replaceAll("/run/systemd/system", join(root, "systemd-running"))
      .replaceAll("/etc/systemd/system", join(root, "missing-system"))
      .replaceAll("/usr/local/lib/systemd/system", join(root, "fallback/units"))
      .replaceAll("/usr/lib/systemd/system", join(root, "other-units")));
    const result = Bun.spawnSync(["sh", script, "--name-suffix", "lab-8", agent], { env: { ...env, MOCK_ROOT: root } });
    expect(result.stderr.toString()).toContain("reports every minute");
    expect(result.exitCode).toBe(0);
    expect(readFileSync(join(state, "identity/args"), "utf8")).toEndWith("--name-suffix\nlab-8\n");
    expect(readFileSync(join(root, "fallback/units/device-audit-endpoint.service"), "utf8"))
      .toContain(`ReadWritePaths=${state}/identity`);
    expect(statSync(state).mode & 0o777).toBe(0o751);
    expect(readFileSync(join(root, "journal-queries"), "utf8")).not.toContain("aaaaaaaa");
    expect(readFileSync(join(root, "journal-queries"), "utf8")).toContain("cccccccc");
  });
});

// A Linux host whose systemd is a small fake: units live in root/units, and a
// started service delivers one accepted report.
function linuxHost(root: string, script: string, env: Record<string, string>) {
  const put = (name: string, content: string) =>
    writeFileSync(join(root, "commands", name), "#!/bin/sh\nset -eu\n" + content, { mode: 0o755 });
  put("uname", 'case "$1" in -s) echo Linux;; -m) echo arm64;; esac');
  put("sleep", ":");
  put("journalctl", 'echo "telemetry delivered: status=accepted"');
  put("systemctl", `echo "$*" >> "${root}/systemctl"
case "$*" in
  "restart device-audit-endpoint.service"|"start device-audit-endpoint.service") echo x >> "${root}/started"; echo active > "${root}/active" ;;
  "stop device-audit-endpoint.service") rm -f "${root}/active" ;;
  "is-active device-audit-endpoint.service") cat "${root}/active" 2>/dev/null || { echo inactive; exit 3; } ;;
  *FragmentPath*) for unit; do :; done; [ ! -f "${root}/units/$unit" ] || echo "${root}/units/$unit" ;;
  *InvocationID*) printf '%032d\\n' "$(cat "${root}/started" 2>/dev/null | wc -l)" ;;
esac`);
  for (const dir of ["systemd-running", "units", "users"]) mkdirSync(join(root, dir));
  writeFileSync(join(root, "users/1000"), "");
  const agent = join(root, "endpoint-agent");
  writeFileSync(agent, readFileSync(agent, "utf8").replace('mkdir -p "$state"',
    'mkdir -p "$state"\nfor f in mesh-address controller-mesh.pub controller-ack.pub derp-region.json; do echo fixture > "$state/$f"; done'));
  writeFileSync(script, readFileSync(script, "utf8")
    .replaceAll("/run/systemd/system", join(root, "systemd-running"))
    .replaceAll("/run/device-audit", join(root, "run"))
    .replaceAll("/run/systemd/users", join(root, "users"))
    .replaceAll("/etc/systemd/user", join(root, "user"))
    .replaceAll("/etc/systemd/system", join(root, "units")));
  const read = (name: string) => existsSync(join(root, name)) ? readFileSync(join(root, name), "utf8") : "";
  return { agent, read, run: (...args: string[]) => Bun.spawnSync(["sh", script, ...args], { env }) };
}

test("runs the Linux agent as an unprivileged user it creates once", () => {
  return fixture((root, script, _archive, _sha, env) => {
    const host = linuxHost(root, script, env);
    const first = host.run(host.agent);
    expect(first.stderr.toString()).toContain("reports every minute");
    expect(first.exitCode).toBe(0);
    expect(host.read("useradd")).toContain("--system --user-group");
    expect(host.read("useradd")).toContain("--no-create-home");
    // Enrollment creates the signing key, so it must run as the service user.
    expect(host.read("runuser")).toContain(`-- ${root}/installed/endpoint-agent --enroll`);

    const unit = host.read("units/device-audit-endpoint.service");
    expect(unit).toContain("User=device-audit\n");
    expect(unit).toContain("CapabilityBoundingSet=\n");
    expect(unit).toContain("ProtectSystem=strict\n");
    expect(unit).not.toContain("--write-hardware-identity");
    const hardware = host.read("units/device-audit-hardware.service");
    expect(hardware).toContain("--write-hardware-identity\n");
    expect(hardware).toContain("CapabilityBoundingSet=\n");
    expect(hardware).toContain("PrivateNetwork=yes\n");
    // Only the hourly drive health command holds device capabilities.
    const storage = host.read("units/device-audit-storage.service");
    expect(storage).toContain("--write-storage-health\n");
    expect(storage).toContain("CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SYS_RAWIO\n");
    expect(storage).toContain("PrivateNetwork=yes\n");
    expect(unit).toContain("device-audit-storage.service device-audit-storage.timer device-audit-update.path\n");
    expect(host.read("units/device-audit-storage.timer")).toContain("OnUnitInactiveSec=1h\n");
    // The rating prompt runs in each user's session, now and after a login.
    expect(host.read("user/device-audit-prompt.service")).toContain("--session-prompt\n");
    expect(host.read("user/timers.target.wants/device-audit-prompt.timer")).toContain("WantedBy=timers.target");
    expect(host.read("systemctl")).toContain("--user --machine=1000@.host start device-audit-prompt.timer");
    // The enrollment config holds the installer key and must not stay behind.
    expect(readdirSync(join(root, "state")).sort()).toEqual(["identity", "update"]);
    // Updates install from a second copy of the agent, which root alone runs.
    expect(host.read("installed/device-audit-updater")).toBe(host.read("installed/endpoint-agent"));
    const update = host.read("units/device-audit-update.service");
    expect(update).toContain(`ExecStart=${root}/installed/device-audit-updater --apply-update --agent ${root}/installed/endpoint-agent --state-dir ${root}/state/identity --unit-dir ${root}/units --user device-audit --group `);
    expect(update).toContain(`ReadWritePaths=${root}/installed ${root} ${root}/state/update ${root}/state/identity\n`);
    expect(update).toContain("PrivateNetwork=yes\n");
    expect(host.read("units/device-audit-update.path")).toContain(`PathExists=${root}/state/identity/update/request.json\n`);
    expect(unit).toContain("Type=notify\n");
    expect(unit).toContain("device-audit-update.path\n");
    for (const name of readdirSync(join(root, "units"))) expect(host.read("units/" + name)).not.toContain("@@");

    expect(host.run(host.agent).exitCode).toBe(0);
    expect(host.read("useradd").trim().split("\n")).toHaveLength(1);
  });
});

test("a rerun stops the service for enrollment and a failed rerun starts it again", () => {
  return fixture((root, script, _archive, _sha, env) => {
    const host = linuxHost(root, script, env);
    // The daemon holds the identity lock for as long as it runs.
    writeFileSync(host.agent, readFileSync(host.agent, "utf8").replace('mkdir -p "$state"',
      `[ ! -f "${root}/active" ] || { echo "identity in use" >&2; exit 1; }\n[ ! -f "${root}/offline" ] || { echo offline >&2; exit 1; }\nmkdir -p "$state"`));
    expect(host.run(host.agent).exitCode).toBe(0);
    expect(host.run(host.agent).exitCode).toBe(0);

    writeFileSync(join(root, "offline"), "");
    const failed = host.run(host.agent);
    expect(failed.exitCode).not.toBe(0);
    expect(failed.stderr.toString()).toContain("offline");
    expect(host.read("active")).toBe("active\n");
  });
});

test("uninstall removes the service, agent, identity and the user it created", () => {
  return fixture((root, script, _archive, _sha, env) => {
    const host = linuxHost(root, script, env);
    expect(host.run(host.agent).exitCode).toBe(0);
    // A rerun must not forget that an earlier run created the user.
    expect(host.run(host.agent).exitCode).toBe(0);
    const uninstaller = join(root, "installed/device-audit-uninstall");
    expect(readFileSync(uninstaller, "utf8")).not.toContain(config.installer_key);

    const refused = Bun.spawnSync(["setsid", "sh", uninstaller], { env });
    expect(refused.exitCode).not.toBe(0);
    expect(refused.stderr.toString()).toContain("--yes");
    expect(existsSync(join(root, "state/identity/admission.json"))).toBe(true);

    const kept = Bun.spawnSync(["sh", uninstaller, "--yes", "--keep-identity"], { env });
    expect(kept.exitCode).toBe(0);
    expect(readdirSync(join(root, "units"))).toEqual([]);
    expect(readdirSync(join(root, "user"))).toEqual(["timers.target.wants"]);
    expect(readdirSync(join(root, "user/timers.target.wants"))).toEqual([]);
    expect(host.read("systemctl")).toContain("--user --machine=1000@.host stop device-audit-prompt.timer");
    // The uninstaller stays and still knows that the script created the user.
    expect(readdirSync(join(root, "installed"))).toEqual(["device-audit-uninstall"]);
    expect(readFileSync(uninstaller, "utf8")).toContain("created_user=yes\n");
    expect(existsSync(join(root, "state/identity/admission.json"))).toBe(true);
    expect(host.read("userdel")).toBe("");

    expect(host.run(host.agent).stderr.toString()).toContain("already enrolled");
    const removed = host.run("--uninstall", "--yes");
    expect(removed.exitCode).toBe(0);
    expect(removed.stderr.toString()).toContain("retire the device");
    expect(existsSync(join(root, "state"))).toBe(false);
    expect(readdirSync(join(root, "units"))).toEqual([]);
    expect(readdirSync(join(root, "installed"))).toEqual([]);
  });
});

test("uninstall removes nothing while a service is still starting", () => {
  return fixture((root, script, _archive, _sha, env) => {
    const host = linuxHost(root, script, env);
    expect(host.run(host.agent).exitCode).toBe(0);
    const systemctl = join(root, "commands/systemctl");
    const fake = readFileSync(systemctl, "utf8");
    writeFileSync(systemctl, fake.replace('case "$*" in', 'case "$*" in\n  "is-active "*) echo activating; exit 3 ;;'));
    const before = [readdirSync(join(root, "units")), readdirSync(join(root, "installed"))];
    const refused = host.run("--uninstall", "--yes");
    expect(refused.exitCode).not.toBe(0);
    expect(refused.stderr.toString()).toContain("nothing was removed");
    expect([readdirSync(join(root, "units")), readdirSync(join(root, "installed"))]).toEqual(before);
    expect(existsSync(join(root, "state/identity/admission.json"))).toBe(true);
    expect(host.read("systemctl")).not.toContain("disable device-audit");

    writeFileSync(systemctl, fake);
    expect(host.run("--uninstall", "--yes").exitCode).toBe(0);
    expect(existsSync(join(root, "state"))).toBe(false);
  });
});

test("uninstall leaves a service user it did not create", () => {
  return fixture((root, script, _archive, _sha, env) => {
    const host = linuxHost(root, script, env);
    writeFileSync(join(root, "useradd"), "created by an administrator\n");
    expect(host.run(host.agent).exitCode).toBe(0);
    expect(host.run("--uninstall", "--yes").exitCode).toBe(0);
    expect(host.read("userdel")).toBe("");
  });
});

test("macOS uninstall removes the agent and identity without systemd", () => {
  return fixture((root, script, _archive, _sha, env) => {
    expect(Bun.spawnSync(["sh", script, "--automatic", join(root, "endpoint-agent")], { env }).exitCode).toBe(0);
    expect(existsSync(join(root, "useradd"))).toBe(false);
    expect(Bun.spawnSync(["sh", script, "--uninstall", "--yes"], { env }).exitCode).toBe(0);
    expect(existsSync(join(root, "systemctl"))).toBe(false);
    expect(existsSync(join(root, "state"))).toBe(false);
    expect(readdirSync(join(root, "installed"))).toEqual([]);
  });
});

test("discovery must advertise installer redemption", () => {
  expect(acceptsInstallers("component_part_number, installer_token_request_v2")).toBe(true);
  expect(acceptsInstallers("installer_token_request_v2")).toBe(true);
  // A proxy that strips the header, or an old controller, cannot enroll new agents.
  expect(acceptsInstallers(null)).toBe(false);
  expect(acceptsInstallers("component_part_number")).toBe(false);
  expect(acceptsInstallers("installer_token_request_v20")).toBe(false);
});

test("names a missing download tool instead of blaming the network", () => {
  return fixture((root, script, _archive, _sha, env) => {
    // Only the basic tools the script needs before downloading; no curl or wget.
    const bare = join(root, "bare");
    mkdirSync(bare);
    for (const tool of ["sh", "mktemp", "rm", "tr", "cat", "awk", "sed", "tar", "sha256sum"]) {
      const path = Bun.which(tool);
      if (path) symlinkSync(path, join(bare, tool));
    }
    for (const mock of ["id", "uname"]) symlinkSync(join(root, "commands", mock), join(bare, mock));
    const result = Bun.spawnSync([join(bare, "sh"), script], { env: { ...env, PATH: bare } });
    expect(result.stderr.toString()).toContain("install curl or wget");
    expect(result.stderr.toString()).not.toContain("could not resolve the endpoint-agent release");
    expect(result.exitCode).not.toBe(0);
  });
});

// One test per code: each spawns the full installer, so a shared test would
// exceed bun's per-test timeout on a loaded machine.
test.each([
  ["relay_cert_pin_mismatch", "relay certificate changed"],
  ["relay_tls_failed", "TLS verification failed"],
  ["relay_unreachable", "relay.example:443"],
  ["relay_admission_denied", "refused this device's network key"],
  ["mesh_admission_denied", "Manage device"],
  ["controller_unreachable", "controller did not answer"],
  ["controller_unavailable", "HTTP 408/429/5xx"],
  ["clock_skew_or_expired", "timedatectl"],
  ["signature_rejected", "rerun onboarding with a new installer"],
  ["device_revoked", "re-enroll"],
  ["sequence_replay", "snapshot or cloned"],
  ["enrollment_rejected", "Devices > Manage device"],
  ["invalid_payload", "versions are compatible"],
  ["ack_verification_failed", "acknowledgement key differs"],
  ["unknown_future_code", "unknown_future_code"],
] satisfies Array<[string, string]>)("maps delivery failure code %s to its cause and fix on Linux", (code, expected) => {
  return fixture((root, script, _archive, _sha, env) => {
    const put = (name: string, content: string) =>
      writeFileSync(join(root, "commands", name), "#!/bin/sh\nset -eu\n" + content, { mode: 0o755 });
    put("uname", 'case "$1" in -s) echo Linux;; -m) echo arm64;; esac');
    put("systemctl", [
      'case "$1" in',
      'restart) : > "$MOCK_ROOT/restarted";;',
      'show) if [ ! -f "$MOCK_ROOT/restarted" ]; then echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; else echo bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; fi;;',
      'esac',
    ].join("\n"));
    put("sleep", ":");
    put("journalctl", [
      'echo \'delivery relay "relay.example:443"\'',
      `echo 'delivery failed reason=${code}: synthetic detail'`,
    ].join("\n"));
    mkdirSync(join(root, "systemd-running"));
    mkdirSync(join(root, "units"));
    const agent = join(root, "endpoint-agent");
    const contents = readFileSync(agent, "utf8").replace('echo fixture > "$state/admission.json"',
      'for f in mesh-address controller-mesh.pub controller-ack.pub derp-region.json; do echo fixture > "$state/$f"; done');
    writeFileSync(agent, contents);
    writeFileSync(script, readFileSync(script, "utf8")
      .replaceAll("/run/systemd/system", join(root, "systemd-running"))
      .replaceAll("/etc/systemd/system", join(root, "units")));
    const result = Bun.spawnSync(["sh", script, agent], { env: { ...env, MOCK_ROOT: root } });
    const stderr = result.stderr.toString();
    expect(result.exitCode).not.toBe(0);
    expect(stderr).toContain(`(${code})`);
    expect(stderr).toContain(expected);
  });
});

test("Linux diagnose_delivery maps every deliveryReason constant from delivery_diagnostics.go without falling back", () => {
  const goSource = readFileSync(join(import.meta.dir, "../../../apps/endpoint-agent/delivery_diagnostics.go"), "utf8");
  const reasons = [...goSource.matchAll(/deliveryReason\w+\s*=\s*"([a-z0-9_]+)"/g)]
    .map((m) => m[1])
    .filter((r) => r !== "unknown");
  expect(reasons.length).toBeGreaterThan(0);

  const script = linuxScript(config, "Test");
  const fnStart = script.indexOf("diagnose_delivery()");
  const fnEnd = script.indexOf("\n}", fnStart);
  expect(fnStart).toBeGreaterThan(0);
  expect(fnEnd).toBeGreaterThan(fnStart);
  const helper = script.slice(fnStart, fnEnd + 2);

  for (const reason of reasons) {
    const result = Bun.spawnSync(["sh", "-eu", "-c", `unit=device-audit-endpoint.service; state_dir=/var/lib/device-audit/identity\n${helper}\ndiagnose_delivery "$1" "relay.example:443"`, "sh", reason]);
    const out = result.stdout.toString().trim();
    expect(result.exitCode).toBe(0);
    expect(out.length).toBeGreaterThan(0);
    expect(out).not.toContain(`Delivery failed with code '${reason}'`);
  }
});

test("part price readiness maps every reason from packages/pricing and surfaces unknown reasons", () => {
  const pricingSource = readFileSync(join(import.meta.dir, "../../../packages/pricing/catalog.go"), "utf8");
  const reasons = [...pricingSource.matchAll(/Readiness[A-Z]\w*\s*=\s*"([a-z0-9_]+)"/g)].map((m) => m[1]);
  expect(reasons.length).toBeGreaterThan(0);
  for (const reason of reasons) {
    expect(partPriceReadinessFixes[reason]?.trim().length).toBeGreaterThan(0);
    const parsed = readPartPriceStatus({ enabled: true, reason, last_success: "2026-12-01T10:00:00Z" });
    expect(parsed?.message).toBe(partPriceReadinessFixes[reason]);
  }
  const unknown = readPartPriceStatus({ enabled: true, reason: "provider_throttled", last_success: "2026-12-01T10:00:00Z" });
  expect(unknown?.message).toContain("provider_throttled");
  expect(unknown?.message).not.toContain("Last successful price lookup");
  expect(unknown?.message).not.toContain("Price provider configured");
  const withMarkets = readPartPriceStatus({ enabled: true, supported_markets: ["US", "GB", "DE"] });
  expect(withMarkets?.supportedMarkets).toEqual(["US", "GB", "DE"]);
  expect(defaultMarketFor(withMarkets?.supportedMarkets)).toBe("US");
  expect(defaultMarketFor(["IN", "US", "GB", "DE"])).toBe("IN");
});

test("part price error formatting maps every Go code with role-safe fixes", () => {
  const pricingSource = readFileSync(join(import.meta.dir, "../../../packages/pricing/catalog.go"), "utf8");
  const readiness = [...pricingSource.matchAll(/Readiness[A-Z]\w*\s*=\s*"([a-z0-9_]+)"/g)].map((m) => m[1]);
  const errorCodes = [...pricingSource.matchAll(/Error[A-Z]\w*\s*=\s*"([a-z0-9_]+)"/g)].map((m) => m[1]);
  expect(readiness.length).toBeGreaterThan(0);
  expect(errorCodes.length).toBeGreaterThan(0);

  for (const code of errorCodes) {
    expect(partPriceErrorFixes[code]?.admin.trim().length).toBeGreaterThan(0);
    expect(partPriceErrorFixes[code]?.viewer.trim().length).toBeGreaterThan(0);
  }
  for (const code of [...readiness, ...errorCodes]) {
    const adminMsg = formatPartPriceError({ reason: code }, 502, "admin");
    const viewerMsg = formatPartPriceError({ reason: code }, 502, "viewer");
    expect(adminMsg.length).toBeGreaterThan(0);
    expect(viewerMsg.length).toBeGreaterThan(0);
    // Viewers never see host commands, env vars, or readiness internals.
    expect(viewerMsg).not.toContain("setup.sh");
    expect(viewerMsg).not.toContain("DEVICE_AUDIT_");
    expect(viewerMsg).not.toContain("check-config");
  }
  expect(formatPartPriceError({ reason: "bad_key" }, 502, "admin")).toContain("sh infra/deploy/setup.sh --part-prices");
  expect(formatPartPriceError({ reason: "disabled" }, 503, "admin")).toContain("sh infra/deploy/setup.sh --part-prices");
  expect(formatPartPriceError({ reason: "bad_key" }, 502, "viewer")).toContain("Ask your Device Audit admin");
  expect(formatPartPriceError({ reason: "disabled" }, 503, "viewer")).toContain("Ask your Device Audit admin");
  expect(formatPartPriceError({ reason: "unavailable" }, 502, "viewer")).toContain("Ask your Device Audit admin");

  const parsedMarket = readPartPriceError({ reason: "unsupported_market", supported_markets: ["US", "GB", "DE"] });
  expect(formatPartPriceError(parsedMarket, 400, "viewer")).toContain("United States (US), United Kingdom (GB), Germany (DE)");
  expect(formatPartPriceError(parsedMarket, 400, "admin")).toContain("United States (US), United Kingdom (GB), Germany (DE)");
});

test("adminRejectionFix returns named 16 KiB guidance for ca_pem_too_large and rejects unknown codes", () => {
  expect(adminRejectionFix("ca_pem_too_large")).toContain("16 KiB");
  expect(adminRejectionFix("tls_required")).toContain("HTTPS");
  expect(adminRejectionFix("enrollment_settings_required")).toContain("Onboarding");
  for (const [code, fix] of Object.entries(adminRejectionFixes)) {
    expect(adminRejectionFix(code)).toBe(fix);
    expect(fix.trim().length).toBeGreaterThan(0);
  }
  expect(adminRejectionFix("unknown_mesh_code")).toBeUndefined();
});

test("formatHardwareLabel and formatHardwareName format canonical hardware labels consistently", () => {
  expect(formatHardwareLabel("hp")).toBe("HP");
  expect(formatHardwareLabel("asus")).toBe("ASUS");
  expect(formatHardwareLabel("elitebook 840 g8")).toBe("EliteBook 840 G8");
  expect(formatHardwareLabel("poweredge r760xa")).toBe("PowerEdge R760XA");
  expect(formatHardwareLabel("optiplex 7020")).toBe("OptiPlex 7020");
  expect(formatHardwareLabel("thinkpad t14 gen5")).toBe("ThinkPad T14 Gen5");
  expect(formatHardwareLabel("nitro v 15 anv15-51")).toBe("Nitro V 15 ANV15-51");
  expect(formatHardwareName("hp", "elitebook 840 g8")).toBe("HP EliteBook 840 G8");
  expect(formatHardwareName("dell", "latitude 5450", 2024)).toBe("Dell Latitude 5450 (2024)");
  expect(formatHardwareName("", "latitude 5450")).toBe("Latitude 5450");
  expect(formatHardwareName("dell", "")).toBe("Dell");
  expect(formatHardwareName(null, undefined)).toBe("");
});
