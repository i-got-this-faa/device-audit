import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { linuxScript, type EnrollmentConfig } from "../dashboard/src/lib/installer-files";

const config: EnrollmentConfig = {
  schema_version: "device-audit.enrollment-config.v1",
  deployment_id: "test",
  installer_id: "test",
  origins: ["https://controller.example"],
  ca_pem: null,
  device_prefix: "test",
  installer_key: "fixture",
  expires_at: "2027-01-01T00:00:00Z",
};

function fixture(run: (root: string, script: string, archive: string, sha: string, env: Record<string, string>) => void) {
  const root = mkdtempSync(join(tmpdir(), "device-audit-installer-test-"));
  try {
    const bin = join(root, "commands");
    mkdirSync(bin);
    writeFileSync(join(bin, "id"), "#!/bin/sh\necho 0\n", { mode: 0o755 });
    writeFileSync(join(bin, "uname"), '#!/bin/sh\ncase "$1" in -s) echo Darwin;; -m) echo arm64;; esac\n', { mode: 0o755 });
    writeFileSync(join(bin, "curl"), '#!/bin/sh\necho attempted >> "$MOCK_DOWNLOADS"\nexit 22\n', { mode: 0o755 });
    writeFileSync(join(root, "endpoint-agent"), `#!/bin/sh
state="$3"
mkdir -p "$state"
echo fixture > "$state/admission.json"
echo '{"device_id":"test-device"}'
`, { mode: 0o755 });
    const asset = "device-audit-endpoint-agent-v1.0.3-darwin-arm64.tar.gz";
    const archive = join(root, asset);
    expect(Bun.spawnSync(["tar", "-czf", archive, "-C", root, "endpoint-agent"]).exitCode).toBe(0);
    const sha = join(root, "SHA256SUMS");
    writeFileSync(sha, `${createHash("sha256").update(readFileSync(archive)).digest("hex")}  ${asset}\n`);
    const script = join(root, "onboard.sh");
    writeFileSync(script, linuxScript(config, "Test")
      .replace('bin_dir="/usr/local/bin"', `bin_dir="${root}/installed"`));
    run(root, script, archive, sha, {
      PATH: `${bin}:${process.env.PATH}`,
      MOCK_DOWNLOADS: join(root, "downloads"),
      TMPDIR: root,
      DEVICE_AUDIT_STATE_ROOT: join(root, "state"),
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test("installs and enrolls from a verified local archive without a GitHub request", () => {
  fixture((root, script, archive, sha, env) => {
    const result = Bun.spawnSync(["sh", script, "--archive", archive, sha], { env });
    expect(result.stderr.toString()).toContain("enrolled as test-device");
    expect(result.exitCode).toBe(0);
    expect(existsSync(join(root, "installed/endpoint-agent"))).toBe(true);
    expect(existsSync(join(root, "state/identity/admission.json"))).toBe(true);
    expect(existsSync(join(root, "state/identity/derp-region.json"))).toBe(false);
    expect(existsSync(env.MOCK_DOWNLOADS)).toBe(false);
  });
});

test("rejects a checksum mismatch before installing or enrolling", () => {
  fixture((root, script, archive, sha, env) => {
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
  fixture((root, script, _archive, _sha, env) => {
    const result = Bun.spawnSync(["sh", script], { env: { ...env, DEVICE_AUDIT_RELEASE_TAG: "v1.0.3" } });
    expect(result.stderr.toString()).toContain("--archive <archive> <SHA256SUMS>");
    expect(result.exitCode).not.toBe(0);
    expect(existsSync(env.MOCK_DOWNLOADS)).toBe(true);
    expect(existsSync(join(root, "installed"))).toBe(false);
  });
});
