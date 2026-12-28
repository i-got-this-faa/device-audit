"use client";

import { useEffect, useMemo, useState, type FormEvent } from "react";
import Link from "next/link";
import { ArrowDownIcon, ArrowUpIcon, XIcon } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import { columnsFor, DataTable } from "@/components/data-table";
import { SectionCards } from "@/components/section-cards";
import { StatusText, type Tone } from "@/components/status-text";
import { ConsoleHeader, useConsoleWorkspace } from "@/components/console-workspace";
import { formatCount } from "@/lib/format";
import { signInTarget } from "@/lib/console-routes";
import { acceptsInstallers, download, installCommand, codeCommand, installCodePattern, shellSafeOrigin, installScriptPath, linuxScriptName, windowsConfig, windowsConfigName, type EnrollmentConfig } from "@/lib/installer-files";
import { adminRequest } from "@/lib/admin-request";
import { groupIDPattern } from "@/lib/format";
import { isRecord, useConsoleData, type RequestState } from "@/lib/use-console-data";

type Settings = { origins: string[]; ca_pem: string | null };
type Installer = {
  id: string; label: string; device_prefix: string; max_uses: number; uses: number;
  created_by: string; created_at: string; expires_at: string; revoked_at: string | null; group_id?: string;
};
type Issued = { installer: Installer; config: EnrollmentConfig; tlsPin?: string; code?: { value: string; lifetimeMS: number } };

const maxOrigins = 8;
const lifetimes = [{ hours: 24, label: "1 day" }, { hours: 72, label: "3 days" }, { hours: 168, label: "7 days" }, { hours: 720, label: "30 days" }];

function readSettings(raw: unknown): Settings | undefined {
  if (!isRecord(raw) || !Array.isArray(raw.origins) || !raw.origins.every((o) => typeof o === "string")) return;
  return { origins: raw.origins, ca_pem: typeof raw.ca_pem === "string" ? raw.ca_pem : null };
}

function isInstaller(value: unknown): value is Installer {
  return isRecord(value) && typeof value.id === "string" && typeof value.label === "string" && typeof value.device_prefix === "string" &&
    typeof value.max_uses === "number" && typeof value.uses === "number" && typeof value.expires_at === "string" &&
    (value.revoked_at === null || typeof value.revoked_at === "string") && (value.group_id === undefined || typeof value.group_id === "string");
}

// readAt is when the list arrived; it classifies expiry for the cards and the
// table alike, and every refresh advances it.
type InstallerList = { installers: Installer[]; readAt: number };

function readInstallers(raw: unknown): InstallerList | undefined {
  if (!isRecord(raw) || !Array.isArray(raw.installers) || !raw.installers.every(isInstaller)) return;
  return { installers: raw.installers, readAt: Date.now() };
}

function readIssued(raw: unknown): Issued | undefined {
  if (!isRecord(raw) || !isInstaller(raw.installer) || !isRecord(raw.config) || raw.config.schema_version !== "device-audit.enrollment-config.v1") return;
  // The key and origins go into a shell command; accept only the shapes the controller issues.
  const { installer_key: key, origins } = raw.config;
  if (typeof key !== "string" || !/^[0-9a-f]{64}$/.test(key) || !Array.isArray(origins) || origins.length === 0 || !origins.every((o) => typeof o === "string" && shellSafeOrigin.test(o))) return;
  const pin = raw.tls_pin_sha256;
  if (pin !== undefined && (typeof pin !== "string" || !/^[A-Za-z0-9+/]{43}=$/.test(pin))) return;
  const { install_code: value, install_code_expires_at: expires } = raw;
  // Both times come from the controller, so a wrong clock here does not matter.
  const lifetimeMS = typeof expires === "string" ? Date.parse(expires) - Date.parse(raw.installer.created_at) : NaN;
  const code = typeof value === "string" && installCodePattern.test(value) && lifetimeMS > 0 ? { value, lifetimeMS } : undefined;
  return { installer: raw.installer, config: raw.config as EnrollmentConfig, tlsPin: pin, code };
}

// canonicalOrigin returns https://host[:port] for an address, or undefined.
function canonicalOrigin(value: string) {
  try {
    const url = new URL(value.trim().includes("://") ? value.trim() : "https://" + value.trim());
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash || (url.pathname !== "/" && url.pathname !== "")) return;
    return url.origin;
  } catch {
    return undefined;
  }
}

function Problem({ message, onReauth }: { message: string; onReauth?: () => void }) {
  return <Alert role="alert" variant="destructive">
    <AlertDescription className="grid gap-2">
      <span>{message}</span>
      {message.includes("Sign in again") && <Button asChild variant="outline" size="sm" className="w-fit">
        <a href={signInTarget("/console/onboarding")} onClick={onReauth}>Sign in again</a>
      </Button>}
    </AlertDescription>
  </Alert>;
}

const settingsDraftKey = "device-audit.onboarding-settings-draft.v1";

function loadDraft(): { origins: string[]; ca: string } | undefined {
  if (typeof sessionStorage === "undefined") return;
  try {
    const raw = sessionStorage.getItem(settingsDraftKey);
    if (!raw) return;
    sessionStorage.removeItem(settingsDraftKey);
    const parsed: unknown = JSON.parse(raw);
    if (isRecord(parsed) && Array.isArray(parsed.origins) && parsed.origins.every((o) => typeof o === "string") && parsed.origins.length > 0 && typeof parsed.ca === "string") {
      return { origins: parsed.origins, ca: parsed.ca };
    }
  } catch {
    return;
  }
}

function saveDraft(origins: string[], ca: string) {
  if (typeof sessionStorage === "undefined") return;
  try {
    sessionStorage.setItem(settingsDraftKey, JSON.stringify({ origins, ca }));
  } catch {
    // Ignore storage quota or private-mode restrictions.
  }
}

function clearDraft() {
  if (typeof sessionStorage === "undefined") return;
  try {
    sessionStorage.removeItem(settingsDraftKey);
  } catch {
    // Ignore storage errors.
  }
}

// snapshot compares form contents with saved settings, ignoring the
// normalization a save applies.
function snapshot(origins: string[], ca: string) {
  return JSON.stringify([origins.map((o) => canonicalOrigin(o) ?? o), ca.trim()]);
}

function SettingsForm({ initial, deploymentCA, saved, csrf, onSaved }: { initial: Settings; deploymentCA: boolean; saved: boolean; csrf: string; onSaved: () => void }) {
  const { sessionExpired } = useConsoleWorkspace();
  const [draft] = useState(loadDraft);
  const [origins, setOrigins] = useState(draft ? draft.origins : initial.origins);
  const [ca, setCA] = useState(draft ? draft.ca : (initial.ca_pem ?? ""));
  const [pending, setPending] = useState(false);
  const [problem, setProblem] = useState<string>();
  const [done, setDone] = useState(false);
  const [checkNote, setCheckNote] = useState<string>();
  const [checking, setChecking] = useState(false);
  // When a refresh brings other saved settings, an unedited form takes them;
  // an edited one keeps its edits and says that the saved settings changed.
  const incoming = snapshot(initial.origins, initial.ca_pem ?? "");
  const [baseline, setBaseline] = useState(incoming);
  const [stale, setStale] = useState(false);
  if (incoming !== baseline) {
    setBaseline(incoming);
    const current = snapshot(origins, ca);
    if (current === baseline || current === incoming) {
      setOrigins(initial.origins);
      setCA(initial.ca_pem ?? "");
      setStale(false);
    } else {
      setStale(true);
      setDone(false);
    }
  }

  function move(index: number, by: number) {
    setOrigins((list) => {
      const next = [...list];
      [next[index], next[index + by]] = [next[index + by], next[index]];
      return next;
    });
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const canonical = origins.map(canonicalOrigin);
    if (canonical.some((o) => !o) || new Set(canonical).size !== canonical.length || canonical.length === 0) {
      setProblem("Each address must be a distinct HTTPS origin, such as https://audit.example.org or https://10.0.0.5:8443.");
      return;
    }
    setPending(true);
    setProblem(undefined);
    setDone(false);
    const outcome = await adminRequest("/admin/enrollment-settings", "PUT", csrf, {
      schema_version: "device-audit.enrollment-settings.v1", origins: canonical, ca_pem: ca.trim() ? ca.trim() + "\n" : null,
    }, sessionExpired);
    setPending(false);
    if (!outcome.ok) {
      setProblem(outcome.message);
      return;
    }
    setOrigins(canonical as string[]);
    setStale(false);
    setDone(true);
    clearDraft();
    onSaved();
  }

  async function checkAddresses() {
    if (checking) return;
    const canonical = origins.map(canonicalOrigin);
    if (canonical.some((o) => !o) || new Set(canonical).size !== canonical.length || canonical.length === 0) {
      setProblem("Each address must be a distinct HTTPS origin, such as https://audit.example.org or https://10.0.0.5:8443.");
      setCheckNote(undefined);
      return;
    }
    const trimmedCA = ca.trim();
    if (trimmedCA && (!trimmedCA.includes("-----BEGIN CERTIFICATE-----") || !trimmedCA.includes("-----END CERTIFICATE-----"))) {
      setProblem("CA certificate must be PEM-encoded (-----BEGIN CERTIFICATE----- ... -----END CERTIFICATE-----).");
      setCheckNote(undefined);
      return;
    }
    setProblem(undefined);
    setChecking(true);
    setCheckNote(undefined);
    const currentOrigin = typeof location === "undefined" ? "" : location.origin;
    if (currentOrigin && canonical.includes(currentOrigin)) {
      try {
        const res = await fetch("/v1/enrollment/discovery", { cache: "no-store", headers: { Accept: "application/json" } });
        const capabilities = res.headers.get("X-Device-Audit-Capabilities");
        if (res.ok && !capabilities?.trim()) {
          setCheckNote(`Discovery on ${currentOrigin} answered without the X-Device-Audit-Capabilities header, so endpoints will refuse to enroll. Configure the proxy in front of the controller to pass that response header through, then check again.`);
        } else if (res.ok && !acceptsInstallers(capabilities)) {
          setCheckNote(`The controller on ${currentOrigin} does not support installer enrollment, so endpoints will refuse to enroll. Upgrade the controller to the release that matches this console, then check again.`);
        } else if (res.ok) {
          setCheckNote(`All ${canonical.length} address(es) are valid HTTPS origins. Discovery on ${currentOrigin} answered OK.`);
        } else {
          setCheckNote(`All ${canonical.length} address(es) are valid HTTPS origins, but discovery on ${currentOrigin} returned HTTP ${res.status}.`);
        }
      } catch {
        setCheckNote(`All ${canonical.length} address(es) are valid HTTPS origins, but ${currentOrigin} could not be reached from this browser.`);
      }
    } else {
      setCheckNote(`All ${canonical.length} address(es) are valid HTTPS origins. Remote origins are probed by each endpoint during onboarding.`);
    }
    setChecking(false);
  }

  return <Card>
    <form onSubmit={submit} className="contents" aria-labelledby="onboarding-addresses-title">
      <CardHeader>
        <CardTitle id="onboarding-addresses-title">Controller addresses</CardTitle>
        <CardDescription>Endpoints try these in order and use the first live controller. New installers copy this list.</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        {!saved && <p className="text-sm text-muted-foreground">Not saved yet. This page&apos;s own address is filled in.</p>}
        <ol className="grid gap-2" aria-label="Controller addresses in priority order">
          {origins.map((origin, index) => <li key={index} className="flex items-center gap-2">
            <span className="w-5 text-right text-xs tabular-nums text-muted-foreground">{index + 1}</span>
            <Input value={origin} onChange={(event) => setOrigins((list) => list.map((o, i) => i === index ? event.target.value : o))}
              aria-label={`Address ${index + 1}`} placeholder="https://audit.example.org" autoComplete="off" spellCheck={false}
              className="font-mono text-[13px]" required />
            <Button type="button" variant="ghost" size="icon-sm" aria-label={`Move address ${index + 1} up`} disabled={index === 0} onClick={() => move(index, -1)}><ArrowUpIcon /></Button>
            <Button type="button" variant="ghost" size="icon-sm" aria-label={`Move address ${index + 1} down`} disabled={index === origins.length - 1} onClick={() => move(index, 1)}><ArrowDownIcon /></Button>
            <Button type="button" variant="ghost" size="icon-sm" aria-label={`Remove address ${index + 1}`} disabled={origins.length === 1} onClick={() => setOrigins((list) => list.filter((_, i) => i !== index))}><XIcon /></Button>
          </li>)}
        </ol>
        <Button type="button" variant="outline" size="sm" className="w-fit" disabled={origins.length >= maxOrigins} onClick={() => setOrigins((list) => [...list, ""])}>Add address</Button>
        <div className="grid gap-2">
          <Label htmlFor="onboarding-ca">{deploymentCA ? "Additional CA certificate" : "Controller CA certificate"}</Label>
          <Textarea id="onboarding-ca" value={ca} onChange={(event) => setCA(event.target.value)} rows={4} spellCheck={false}
            className="font-mono text-xs" placeholder="-----BEGIN CERTIFICATE-----" />
          <p className="text-xs text-muted-foreground">{deploymentCA
            ? "This controller’s certificate authority is included automatically."
            : "Add a CA if your controller uses a certificate outside the system trust store."}</p>
        </div>
        {stale && <Alert role="status">
          <AlertTitle>Saved addresses changed</AlertTitle>
          <AlertDescription className="grid gap-2">
            <span>Another administrator saved different settings. Saving this form replaces them.</span>
            <Button type="button" variant="outline" size="sm" className="w-fit"
              onClick={() => { setOrigins(initial.origins); setCA(initial.ca_pem ?? ""); setStale(false); clearDraft(); }}>Load saved settings</Button>
          </AlertDescription>
        </Alert>}
        {problem && <Problem message={problem} onReauth={() => saveDraft(origins, ca)} />}
        {checkNote && <p role="status" className="text-sm text-muted-foreground">{checkNote}</p>}
        {done && <p role="status" className="text-sm text-muted-foreground">Saved. Existing installers keep the addresses they were created with.</p>}
      </CardContent>
      <CardFooter className="flex flex-wrap gap-2">
        <Button type="submit" disabled={pending}>{pending ? "Saving…" : "Save addresses"}</Button>
        <Button type="button" variant="outline" disabled={checking || pending} onClick={() => void checkAddresses()}>{checking ? "Checking…" : "Check addresses"}</Button>
      </CardFooter>
    </form>
  </Card>;
}

function CreateInstaller({ csrf, ready, onIssued }: { csrf: string; ready: boolean; onIssued: (issued: Issued) => void }) {
  const [prefix, setPrefix] = useState("device");
  const { sessionExpired } = useConsoleWorkspace();
  const [pending, setPending] = useState(false);
  const [problem, setProblem] = useState<string>();

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const group = String(data.get("group_id") ?? "").trim();
    setPending(true);
    setProblem(undefined);
    const outcome = await adminRequest("/admin/enrollment-installers", "POST", csrf, {
      schema_version: "device-audit.enrollment-installer-request.v1",
      label: String(data.get("label") ?? "").trim(), device_prefix: String(data.get("device_prefix") ?? ""),
      max_uses: Number(data.get("max_uses")), lifetime_hours: Number(data.get("lifetime_hours")),
      ...(group ? { group_id: group } : {}),
    }, sessionExpired);
    setPending(false);
    const issued = outcome.ok ? readIssued(outcome.raw) : undefined;
    if (!issued) {
      setProblem(outcome.ok ? "The controller returned an unexpected answer." : outcome.message);
      return;
    }
    form.reset();
    setPrefix("device");
    onIssued(issued);
  }

  return <Card>
    <form onSubmit={submit} className="contents" aria-labelledby="onboarding-create-title">
      <CardHeader>
        <CardTitle id="onboarding-create-title">Create installer</CardTitle>
        <CardDescription>An installer enrolls each machine it runs on, up to its device limit, until it expires or you revoke it.</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4 @xl/main:grid-cols-2">
        <div className="grid gap-2 @xl/main:col-span-2">
          <Label htmlFor="installer-label">Installer name</Label>
          <Input id="installer-label" name="label" required maxLength={64} placeholder="Lab A laptops" autoComplete="off" />
        </div>
        <div className="grid gap-2">
          <Label htmlFor="installer-prefix">Device prefix</Label>
          <Input id="installer-prefix" name="device_prefix" required maxLength={32} pattern="[a-z0-9][a-z0-9\-]*" value={prefix}
            onChange={(event) => setPrefix(event.target.value.toLowerCase())} aria-describedby="prefix-guidance" autoCapitalize="none"
            autoComplete="off" spellCheck={false} className="font-mono text-[13px]" />
          <p id="prefix-guidance" className="text-xs text-muted-foreground">Use lowercase letters, numbers and hyphens. Start with a letter or number.</p>
        </div>
        <div className="grid gap-2">
          <Label htmlFor="installer-group">Group (optional)</Label>
          <Input id="installer-group" name="group_id" maxLength={128} pattern={groupIDPattern} placeholder="crie.lab-1"
            autoComplete="off" spellCheck={false} className="font-mono text-[13px]" />
          <p className="text-xs text-muted-foreground">The lab or area its devices join. Letters, digits, . _ : and -.</p>
        </div>
        <div className="grid min-w-0 gap-1.5 border-y py-3 text-sm @xl/main:col-span-2">
          <p className="font-medium">Example device names</p>
          <p className="text-xs text-muted-foreground">Leave the ID blank for the next number or type a custom ID. Admins can rename devices later.</p>
          <dl className="grid min-w-0 gap-x-4 gap-y-2 text-xs @xl/main:grid-cols-2">
            {[["Next number", "001"], ["Custom ID", "front-desk"]].map(([label, id]) =>
              <div key={id} className="grid min-w-0 gap-1">
                <dt className="text-muted-foreground">{label}</dt>
                <dd className="font-mono text-[13px] [overflow-wrap:anywhere]">
                  <span className="text-muted-foreground">{prefix || "device"}-</span><strong>{id}</strong>
                </dd>
              </div>)}
          </dl>
        </div>
        <div className="grid gap-2">
          <Label htmlFor="installer-uses">Device limit</Label>
          <Input id="installer-uses" name="max_uses" type="number" required min={1} max={10000} defaultValue={25} className="tabular-nums" />
          <p className="text-xs text-muted-foreground">Each enrollment attempt counts once.</p>
        </div>
        <div className="grid gap-2">
          <Label htmlFor="installer-lifetime">Valid for</Label>
          <NativeSelect id="installer-lifetime" name="lifetime_hours" defaultValue="168" className="w-full">
            {lifetimes.map(({ hours, label }) => <option key={hours} value={hours}>{label}</option>)}
          </NativeSelect>
        </div>
        {problem && <div className="@xl/main:col-span-2"><Problem message={problem} /></div>}
        {!ready && <p className="text-sm text-muted-foreground @xl/main:col-span-2">Save the controller addresses before creating an installer.</p>}
      </CardContent>
      <CardFooter>
        <Button type="submit" disabled={pending || !ready}>{pending ? "Creating…" : "Create installer"}</Button>
      </CardFooter>
    </form>
  </Card>;
}

function IssuedInstaller({ issued, onDone }: { issued: Issued; onDone: () => void }) {
  const { config, installer, tlsPin, code } = issued;
  const [copied, setCopied] = useState(false);
  const [scriptProblem, setScriptProblem] = useState<string>();
  const [advanced, setAdvanced] = useState(false);
  const [codeExpired, setCodeExpired] = useState(false);
  useEffect(() => {
    if (!code) return;
    const timer = setTimeout(() => { setCodeExpired(true); setCopied(false); }, code.lifetimeMS);
    return () => clearTimeout(timer);
  }, [code]);
  const short = code && !codeExpired;
  const command = short && !advanced ? codeCommand(config.origins, code.value, tlsPin) : installCommand(config, tlsPin);
  const script = linuxScriptName(config.device_prefix);
  async function copy() {
    await navigator.clipboard?.writeText(command);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }
  // The controller renders the same script the command runs.
  async function downloadScript() {
    setScriptProblem(undefined);
    try {
      const response = await fetch(installScriptPath, { headers: { Authorization: `Bearer ${config.installer_key}` }, cache: "no-store" });
      if (!response.ok) throw new Error(String(response.status));
      download(script, await response.text(), "text/x-shellscript");
    } catch {
      setScriptProblem("The controller did not return the script. Copy the command instead, or try again.");
    }
  }
  return <Alert role="status">
    <AlertTitle>{installer.label} is ready</AlertTitle>
    <AlertDescription className="grid min-w-0 gap-4">
      <span>The command and files hold the installer key. The controller shows it only now, so copy or download what you need before you close this.</span>
      <section aria-labelledby="issued-unix" className="grid min-w-0 gap-2">
        <h3 id="issued-unix" className="text-sm font-medium text-foreground">Linux and macOS</h3>
        {short && <label className="flex items-center gap-2">
          <input type="checkbox" checked={advanced} onChange={(event) => { setAdvanced(event.target.checked); setCopied(false); }} />
          Use the longer command, which works until the installer expires and tries every address
        </label>}
        <div className="flex min-w-0 items-start gap-2 rounded-md border bg-muted/40 p-2">
          <code className="min-w-0 flex-1 font-mono text-xs leading-5 text-foreground select-all [overflow-wrap:anywhere]">{command}</code>
          <Button type="button" size="sm" variant="outline" onClick={() => void copy()}>{copied ? "Copied" : "Copy"}</Button>
        </div>
        <p className="text-xs text-muted-foreground">Run it on each machine as any user. It asks for sudo, then for this device&apos;s name, installs the agent from this controller, enrolls, and starts the reporting service. macOS enrolls only. {short && !advanced ? <>The code works for {Math.round(code.lifetimeMS / 60_000)} minutes, on as many machines as the installer allows. Anyone who has it can enroll a device until then. To skip the name prompt, end the command with <code className="font-mono text-foreground">| sh -s -- --automatic</code>.</> : <>{codeExpired && "The short code expired, so this is the longer command. "}It tries each address in order. Append <code className="font-mono text-foreground">--automatic</code> to skip the name prompt.</>}</p>
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" size="sm" variant="secondary" onClick={() => void downloadScript()}>Download script</Button>
          <span className="text-xs text-muted-foreground">Or copy <code className="font-mono">{script}</code> to the machine and run <code className="font-mono">sh {script}</code>.</span>
        </div>
        {scriptProblem && <Problem message={scriptProblem} />}
      </section>
      <section aria-labelledby="issued-windows" className="grid gap-2">
        <h3 id="issued-windows" className="text-sm font-medium text-foreground">Windows</h3>
        <div className="flex flex-wrap gap-2">
          <Button type="button" size="sm" variant="secondary" onClick={() => download(windowsConfigName, windowsConfig(config), "application/json")}>Download Windows config</Button>
          <Button asChild size="sm" variant="secondary"><a href="/admin/enrollment-setup/windows" download="DeviceAuditSetup.exe">Download Setup EXE</a></Button>
        </div>
        <p className="text-xs text-muted-foreground">Put <code className="font-mono text-foreground">{windowsConfigName}</code> next to <code className="font-mono text-foreground">DeviceAuditSetup.exe</code> and run the setup, or browse to the file in the wizard.</p>
      </section>
      <p className="text-xs text-muted-foreground">Leave the ID blank for the next number, or enter an ID such as <code className="font-mono text-foreground">front-desk</code> for <code className="font-mono break-all text-foreground">{config.device_prefix}-front-desk</code>.</p>
      <div><Button type="button" size="sm" onClick={onDone}>Done</Button></div>
    </AlertDescription>
  </Alert>;
}

function installerState(installer: Installer, now: number): { label: string; tone: Tone; active: boolean } {
  if (installer.revoked_at) return { label: "Revoked", tone: "revoked", active: false };
  if (Date.parse(installer.expires_at) <= now) return { label: "Expired", tone: "bad", active: false };
  if (installer.uses >= installer.max_uses) return { label: "Used up", tone: "idle", active: false };
  return { label: "Active", tone: "good", active: true };
}

function InstallerTable({ installers, now, csrf, onChanged }: { installers: Installer[]; now: number; csrf: string; onChanged: () => void }) {
  const { sessionExpired } = useConsoleWorkspace();
  const [view, setView] = useState("active");
  const [problem, setProblem] = useState<string>();
  const active = installers.filter((installer) => installerState(installer, now).active);

  const columns = useMemo(() => {
    async function revoke(installer: Installer) {
      if (!confirm(`Revoke ${installer.label}? Machines that have not finished enrolling with it will be refused.`)) return;
      setProblem(undefined);
      const outcome = await adminRequest(`/admin/enrollment-installers/${installer.id}/revocation`, "POST", csrf, undefined, sessionExpired);
      if (!outcome.ok) setProblem(outcome.message);
      else onChanged();
    }
    const column = columnsFor<Installer>();
    return [
      column.accessor("label", { header: "Installer", filterFn: "includesString", sortFn: "alphanumeric", enableHiding: false,
        cell: ({ row }) => <span className="font-medium">{row.original.label}</span> }),
      column.accessor("device_prefix", { header: "Prefix", sortFn: "alphanumeric",
        cell: ({ row }) => <span className="font-mono text-[13px]">{row.original.device_prefix}</span> }),
      column.accessor((row) => row.group_id ?? "", { id: "group", header: "Group", sortFn: "alphanumeric",
        cell: ({ row }) => row.original.group_id ? <span className="font-mono text-[13px]">{row.original.group_id}</span> : <span className="text-muted-foreground">None</span> }),
      column.accessor("uses", { header: "Used", cell: ({ row }) => <span className="tabular-nums">{formatCount(row.original.uses)} / {formatCount(row.original.max_uses)}</span> }),
      column.accessor("expires_at", { header: "Expires", sortFn: "alphanumeric",
        cell: ({ row }) => <span className="tabular-nums">{new Date(row.original.expires_at).toLocaleString()}</span> }),
      column.display({ id: "status", header: "Status", cell: ({ row }) => {
        const state = installerState(row.original, now);
        return <StatusText tone={state.tone}>{state.label}</StatusText>;
      } }),
      column.display({ id: "actions", header: "", enableHiding: false, cell: ({ row }) => !row.original.revoked_at &&
        <Button type="button" variant="outline" size="sm" onClick={() => void revoke(row.original)} aria-label={`Revoke ${row.original.label}`}>Revoke</Button> }),
    ];
  }, [csrf, now, onChanged, sessionExpired]);

  return <div className="grid gap-2">
    {problem && <Problem message={problem} />}
    <DataTable label="Installers" data={view === "active" ? active : installers} columns={columns} getRowId={(row) => row.id}
      search={{ column: "label", placeholder: "Search installers" }} align={{ uses: "right" }}
      views={[{ value: "active", label: "Active", count: active.length }, { value: "all", label: "All", count: installers.length }]}
      view={view} onViewChange={setView} empty={view === "active" ? "No active installers" : "No installers yet"} />
  </div>;
}

function readProgress(raw: unknown) {
  if (!isRecord(raw) || typeof raw.mesh_configured !== "boolean" || typeof raw.endpoint_reported !== "boolean") return;
  return { mesh: raw.mesh_configured, reported: raw.endpoint_reported, deploymentCA: raw.deployment_ca_included === true };
}

function SetupChecklist({ state, saved, issued }: { state: RequestState<NonNullable<ReturnType<typeof readProgress>>>; saved: boolean; issued: boolean }) {
  const { requestRefresh } = useConsoleWorkspace();
  if (state.kind === "loading") return null;
  if (state.kind === "error") return <div className="px-4 lg:px-6">
    <Alert><AlertDescription>Setup status unavailable.
      <Button variant="link" onClick={requestRefresh}>Try again</Button>
    </AlertDescription></Alert>
  </div>;

  const steps = [
    { done: saved, label: "Controller addresses ready", action: <a className="underline" href="#onboarding-addresses-title">Save the controller addresses</a> },
    { done: state.value.mesh, label: "Mesh delivery configured", action: <>Start the controller with <code>--transport=mesh</code> (setup.sh does this). If it already runs with mesh, its log says why delivery is not configured: look for <code>mesh delivery for enrollment is not configured</code>.</> },
    // A revoked or expired installer cannot enroll anything, unless a device already reported.
    { done: issued || state.value.reported, label: "Installer issued", action: <a className="underline" href="#onboarding-create-title">Create an installer</a> },
    { done: state.value.reported, label: "Endpoint telemetry received", action: "Run the installer on one Windows or Linux device to send its first report." },
  ];
  const remaining = steps.filter(step => !step.done);
  const done = steps.filter(step => step.done);
  // A finished checklist has nothing left to say.
  if (remaining.length === 0) return null;

  return <section aria-label="First device setup" className="mx-4 rounded-xl border bg-card p-4 text-sm lg:mx-6">
    <div className="flex flex-wrap justify-between gap-2">
      <h2 className="font-medium">First device setup</h2>
      {done.length > 0 && <details key={done.length} className="text-muted-foreground">
        <summary className="cursor-pointer">{done.length} of {steps.length} complete</summary>
        <ul className="mt-2 list-disc pl-5">{done.map(step => <li key={step.label}>{step.label}</li>)}</ul>
      </details>}
    </div>
    <ol className="mt-2 list-decimal space-y-1 pl-5">
      {remaining.map(step => <li key={step.label}>{step.action}</li>)}
    </ol>
  </section>;
}

export function OnboardingView() {
  const { session, requestRefresh } = useConsoleWorkspace();
  const progress = useConsoleData("/admin/enrollment-progress", readProgress);
  const settings = useConsoleData("/admin/enrollment-settings", readSettings);
  const installers = useConsoleData("/admin/enrollment-installers", readInstallers);
  const [issued, setIssued] = useState<Issued>();
  const header = <ConsoleHeader title="Onboarding" />;

  if (session.role !== "admin") {
    return <>{header}<div className="px-4 py-4 lg:px-6 md:py-6"><Alert role="alert"><AlertTitle>Administrators only</AlertTitle>
      <AlertDescription>Ask an administrator to create an installer for your machines.</AlertDescription></Alert></div></>;
  }
  const saved = settings.state.kind === "data";
  const missing = settings.state.kind === "error" && settings.state.status === 404;
  const failed = (settings.state.kind === "error" && !missing) || installers.state.kind === "error";
  const list = installers.state.kind === "data" ? installers.state.value : undefined;
  const initial = settings.state.kind === "data" ? settings.state.value :
    { origins: [typeof location === "undefined" ? "" : location.origin], ca_pem: null };

  return <div className="flex flex-col gap-4 py-4 md:gap-6 md:py-6" aria-busy={settings.pending || installers.pending}>
    {header}
    {list && (saved || missing) && <SetupChecklist state={progress.state} saved={saved} issued={list.installers.some((i) => installerState(i, list.readAt).active)} />}
    {list && <SectionCards items={[
      { label: "Active installers", value: formatCount(list.installers.filter((i) => installerState(i, list.readAt).active).length) },
      { label: "Enrollment tokens issued", value: formatCount(list.installers.reduce((sum, i) => sum + i.uses, 0)) },
      { label: "Controller addresses", value: saved ? formatCount(initial.origins.length) : "Not set" },
    ]} />}
    {failed ? <div className="px-4 lg:px-6"><Alert role="alert" variant="destructive">
      <AlertTitle>Onboarding settings could not be loaded</AlertTitle>
      <AlertDescription className="grid gap-2">
        <span>The controller may not have enrollment configured, or the session needs a fresh sign-in.</span>
        <Button variant="outline" size="sm" className="w-fit" onClick={requestRefresh}>Try again</Button>
      </AlertDescription>
    </Alert></div> : settings.state.kind === "loading" && !missing ? <div className="px-4 lg:px-6"><Skeleton className="h-72 w-full rounded-xl" /></div> :
      <div className="grid grid-cols-1 gap-4 px-4 lg:px-6 @3xl/main:grid-cols-2">
        <SettingsForm deploymentCA={progress.state.kind === "data" && progress.state.value.deploymentCA} initial={initial} saved={saved} csrf={session.csrf_token} onSaved={requestRefresh} />
        <div className="grid content-start gap-4">
          <CreateInstaller csrf={session.csrf_token} ready={saved} onIssued={(value) => { setIssued(value); requestRefresh(); }} />
          {issued && <IssuedInstaller issued={issued} onDone={() => setIssued(undefined)} />}
        </div>
      </div>}
    {list && <div className="px-4 lg:px-6"><InstallerTable installers={list.installers} now={list.readAt} csrf={session.csrf_token} onChanged={requestRefresh} /></div>}
    <div className="flex flex-wrap items-center justify-between gap-3 px-4 text-sm text-muted-foreground lg:px-6">
      <p>One-off enrollment with a single token is still available from <Link className="underline underline-offset-4" href="/console/devices">Devices</Link>.</p>
      <Button asChild variant="outline" size="sm"><a href="/admin/enrollment-setup/windows" download="DeviceAuditSetup.exe">Download Windows Setup EXE</a></Button>
    </div>
  </div>;
}
