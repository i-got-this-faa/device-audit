import assert from "node:assert/strict";
import { mkdir, readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { chromium } from "playwright-core";

const fixtures = JSON.parse(await readFile(new URL("../fixtures/devices.json", import.meta.url), "utf8"));
assert.equal(fixtures.fixture, true);
const origin = process.argv[2];
assert.match(origin, /^https:\/\/127\.0\.0\.1:\d+$/);
assert.ok(process.env.BROWSER_PATH, "BROWSER_PATH must name a Chromium executable");
const artifacts = resolve("../../../artifacts/console");
await mkdir(artifacts, { recursive: true });
const browser = await chromium.launch({ executablePath: process.env.BROWSER_PATH, headless: true });
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 } });
const page = await context.newPage();
page.setDefaultTimeout(10_000);
const errors = [];
page.on("pageerror", error => errors.push(error.message));
const control = async action => {
  const response = await context.request.post(`${origin}/__test/${action}`);
  assert.equal(response.status(), 204);
};
const heading = async text => {
  await page.getByRole("heading", { name: text, exact: true }).waitFor();
};
const noProtectedContent = async () => {
  assert.equal(await page.locator("[data-protected]").count(), 0);
  assert.doesNotMatch(await page.locator("body").innerText(), /viewer:browser|admin:browser|unknown:private|Operations laptop|Stores workstation|endpoint:browser/);
  assert.equal(await page.locator('input[name="_csrf"]').count(), 0);
};

try {
  for (const path of ["/console", "/console/devices", "/console/devices/fixture-laptop", "/console/workflows", "/console/access"]) {
    const response = await context.request.get(origin + path, { maxRedirects: 0, headers: { Accept: "text/html" } });
    assert.equal(response.status(), 302);
    assert.equal(response.headers().location, `/auth/login?return_to=${encodeURIComponent(path)}`);
    assert.equal(response.headers()["cache-control"], "no-store");
    assert.doesNotMatch(await response.text(), /viewer:browser|admin:browser|_csrf/);
  }
  console.log("PASS anonymous direct navigation preserves only allowlisted destinations");

  const response = await page.goto(origin + "/console/devices");
  assert.equal(response.status(), 200);
  await heading("Devices");
  assert.equal(page.url(), origin + "/console/devices");
  assert.match(await page.locator(".account").innerText(), /viewer:browser/);
  assert.equal(await page.locator('nav a[aria-current="page"]').innerText(), "Devices");
  assert.equal(await page.getByRole("link", { name: "Console access", exact: true }).count(), 0);
  assert.equal(await page.locator("body").evaluate(el => getComputedStyle(el).fontFamily.includes("Segoe UI")), true);
  assert.equal((await context.cookies()).find(c => c.name === "__Host-device-audit-session").httpOnly, true);
  assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);
  await page.screenshot({ path: resolve(artifacts, "devices-desktop.png"), fullPage: true });
  console.log("PASS real TLS OIDC/PKCE callback returns to requested protected page");

  assert.equal((await page.goto(origin + "/console")).status(), 200);
  await heading("Workspace");
  assert.equal(await page.locator(".pulse-headline").innerText(), "All 3 enrolled devices reported in the last 3m.");
  assert.deepEqual(await page.locator(".roster-row").evaluateAll(rows => rows.map(r => r.dataset.state)), ["current", "current", "current"]);
  assert.match(await page.locator(".fixture-card").innerText(), /1 of 3 devices send synthetic values/);
  assert.match(await page.locator(".health-card").innerText(), /Unknown on every device/);
  for (const width of [1280, 320]) {
    await page.setViewportSize({ width, height: 900 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, `workspace overflow at ${width}px`);
  }
  await page.screenshot({ path: resolve(artifacts, "workspace-narrow.png"), fullPage: true });
  await page.setViewportSize({ width: 1280, height: 900 });
  console.log("PASS workspace fleet status: counts, worst-first roster, fixture and unknown-health notices at 1280 and 320px");

  const fits = async () => assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, `horizontal overflow at ${page.url()}`);
  const freshness = async () => Object.fromEntries(await page.locator(".device-list > li").evaluateAll(rows => rows.map(row => [row.querySelector("a").textContent, row.querySelector(".device-status").dataset.state])));
  const enrolled = await page.goto(origin + "/console/devices");
  assert.equal(enrolled.status(), 200);
  assert.equal(await page.locator(".fixture-context").count(), 0, "enrolled inventory must not carry the fixture catalogue banner");
  assert.deepEqual(await freshness(), { "endpoint:browser-a": "current", "endpoint:browser-b": "current", "endpoint:browser-fixture": "current" });
  const fixtureRow = page.locator(".device-list > li").filter({ hasText: "endpoint:browser-fixture" });
  assert.equal(await fixtureRow.locator(".fixture-badge").innerText(), "Fixture source");
  assert.equal(await page.locator(".device-list > li").filter({ hasText: "endpoint:browser-a" }).locator(".fixture-badge").count(), 0);
  await control("stale-b");
  await page.reload();
  assert.deepEqual(await freshness(), { "endpoint:browser-a": "current", "endpoint:browser-b": "stale", "endpoint:browser-fixture": "current" });
  await control("offline-b");
  await page.reload();
  assert.deepEqual(await freshness(), { "endpoint:browser-a": "current", "endpoint:browser-b": "offline", "endpoint:browser-fixture": "current" });
  for (const width of [1280, 320]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto(origin + "/console/devices");
    await fits();
    await page.getByRole("link", { name: "endpoint:browser-b", exact: true }).click();
    await heading("endpoint:browser-b");
    await fits();
    assert.match(await page.locator(".state-warning").first().innerText(), /Offline: .*historical; current device condition is unknown/);
    const sensors = page.locator(".sensor-list");
    assert.equal(await sensors.locator("div").filter({ hasText: "CPU utilization" }).locator(".sensor-value").innerText(), "0");
    assert.equal(await sensors.locator("div").filter({ hasText: "Network latency" }).locator(".sensor-unit").innerText(), "milliseconds");
    assert.match(await sensors.locator("div").filter({ hasText: "Battery charge" }).innerText(), /Unknown[\s\S]*Sensor unavailable/);
    assert.match(await sensors.locator("div").filter({ hasText: "Temperature" }).innerText(), /Unknown[\s\S]*Not reported in this sample/);
    await page.screenshot({ path: resolve(artifacts, `enrolled-offline-detail-${width}.png`), fullPage: true });
  }
  await page.setViewportSize({ width: 1280, height: 900 });
  await control("devices-outage");
  for (const path of ["/console/devices", "/console/devices/endpoint:browser-a"]) {
    const failed = await page.goto(origin + path);
    assert.equal(failed.status(), 503);
    assert.ok(await page.getByRole("alert").getByText("Device data could not be loaded").isVisible());
    assert.equal(await page.locator(".sensor-list, .device-list, .device-status, .fixture-context").count(), 0);
  }
  await page.screenshot({ path: resolve(artifacts, "enrolled-outage-1280.png"), fullPage: true });
  await control("devices-restore");
  assert.equal((await page.goto(origin + "/console/devices/endpoint:missing")).status(), 404);
  console.log("PASS enrolled inventory freshness: one stopped device turns stale then offline; units, missing reasons, fixture source, outage and 320px layout");
  const fixtureNotice = async () => {
    assert.ok(await page.locator(".fixture-context").getByText("Fixture data", { exact: true }).isVisible());
    assert.match(await page.getByRole("note").innerText(), /synthetic.*not production telemetry/s);
    assert.ok(await page.getByRole("note").getByText(fixtures.fixed_time, { exact: true }).isVisible());
  };
  // Both the renderer and browser use the same named fixture catalogue.
  for (const width of [1280, 640, 320]) {
    await page.setViewportSize({ width, height: 900 });
    for (const scenario of fixtures.scenarios) {
      const path = `/console/devices?fixture=${scenario.name}`;
      const list = await page.goto(origin + path);
      assert.equal(list.status(), scenario.state === "error" ? 503 : 200);
      await fixtureNotice();
      await fits();
      assert.equal(await page.locator(".device-list > li").count(), scenario.device_ids.length);
      for (const id of scenario.device_ids) {
        const device = fixtures.devices.find(device => device.id === id);
        const row = page.locator(".device-list > li").filter({ hasText: id });
        assert.equal(await row.locator(".fixture-badge").innerText(), "Fixture");
        assert.equal(await row.locator(".device-status").getAttribute("data-state"), device.state);
        await row.getByRole("link", { name: device.name, exact: true }).click();
        await heading(device.name);
        await fixtureNotice();
        await fits();
        assert.equal(await page.locator('nav[aria-label="Main navigation"] a[aria-current="page"]').innerText(), "Devices");
        const sensors = page.locator(".sensor-list");
        if (id === "fixture-laptop") {
          assert.equal(await sensors.locator("div").filter({ hasText: "CPU utilization" }).locator(".sensor-value").innerText(), "0");
          for (const reason of ["Sensor unavailable", "Sensor does not apply", "Collection permission denied", "Collection failed"]) {
            assert.ok(await sensors.getByText(reason, { exact: false }).isVisible());
          }
          assert.match(await page.locator(".component-list").innerText(), /Model unknown: not reported/);
          await sensors.getByText("Network latency", { exact: true }).scrollIntoViewIfNeeded();
          const badge = await page.locator(".fixture-context .fixture-badge").boundingBox();
          assert.ok(badge && badge.y >= 0 && badge.y + badge.height <= 900, "fixture badge must remain in view while reading measurements");
          await page.evaluate(() => window.scrollTo(0, 0));
          await page.screenshot({ path: resolve(artifacts, `device-detail-${width}.png`), fullPage: true });
        } else if (id === "fixture-unknown") {
          assert.equal(await sensors.locator(".sensor-value").allTextContents().then(values => values.every(value => value === "Unknown")), true);
          assert.match(await page.locator(".inventory-empty").innerText(), /Inventory unknown/);
        } else {
          assert.match(await page.locator(".inventory-empty").innerText(), /No components reported/);
          assert.match(await sensors.innerText(), /Not reported in this sample/);
        }
        if (device.state === "offline") assert.match(await page.locator(".state-warning").innerText(), /historical.*current device condition is unknown/);
        await page.getByRole("link", { name: "Back to device list", exact: false }).click();
        assert.equal(page.url(), origin + path);
      }
      if (["loading", "error", "empty"].includes(scenario.state)) {
        assert.equal(await page.locator(".sensor-list, .device-list").count(), 0);
        await page.screenshot({ path: resolve(artifacts, `devices-${scenario.name}-${width}.png`), fullPage: true });
        const detail = await page.goto(`${origin}/console/devices/fixture-laptop?fixture=${scenario.name}`);
        assert.equal(detail.status(), scenario.state === "error" ? 503 : 200);
        await fixtureNotice();
        await fits();
        assert.equal(await page.locator(".sensor-list").count(), 0);
        await page.getByRole("link", { name: scenario.state === "empty" ? "Open populated fixture" : "Load ready fixture", exact: true }).click();
        await fixtureNotice();
        assert.ok(await page.locator(scenario.state === "empty" ? ".device-list" : ".sensor-list").isVisible());
      }
    }
  }
  await page.goto(origin + "/console/devices/fixture-laptop?fixture=live");
  for (const [label, deviceName] of [["Offline sample", "Stores workstation"], ["Unknown sample", "Unreported device"], ["Empty component inventory", "Replay device"]]) {
    await page.getByRole("navigation", { name: "Fixture scenarios", exact: true }).getByRole("link", { name: label, exact: true }).click();
    await heading(deviceName);
    await fixtureNotice();
    await fits();
  }
  console.log("PASS detail scenario controls select compatible device samples");
  // A 640 CSS-pixel viewport covers reflow equivalent to 200% zoom on a 1280px layout.
  console.log("PASS named fixture list/detail states at 1280, 640 and 320px; provenance, missing reasons, stale evidence, zero values and recovery");
  for (const path of ["/console/devices/no-such-device?fixture=live", "/console/devices?fixture=missing", "/console/devices?fixture=live&fixture=error"]) {
    assert.equal((await page.goto(origin + path)).status(), 404);
    await fixtureNotice();
    assert.equal(await page.locator(".sensor-list, .device-list").count(), 0);
  }
  await page.goto(origin + "/console/devices?fixture=offline");
  await page.getByRole("link", { name: "Stores workstation", exact: true }).click();
  await page.goBack();
  await heading("Devices");
  await fixtureNotice();
  assert.equal(page.url(), origin + "/console/devices?fixture=offline");
  console.log("PASS invalid fixture/device selections and browser Back preserve explicit fixture state");

  // Persisted history: units, denial, error evidence, pagination and failure states.
  await page.goto(origin + "/console/devices/endpoint:browser-a");
  await page.getByRole("link", { name: /Browse telemetry and error history/ }).click();
  await heading("Device history");
  assert.match(await page.locator(".history-list").innerText(), /percent/);
  await page.getByRole("link", { name: /Next page/ }).click();
  assert.match(await page.locator(".history-list").innerText(), /Collection permission was denied for Temperature/);
  assert.match(await page.locator(".log-refs").innerText(), /log:system: 512 bytes/);
  await page.goto(origin + "/console/devices/endpoint:browser-a/history?from=2026-01-01T00:00:00Z&to=2026-06-01T00:00:00Z");
  await page.getByRole("heading", { name: "History selection is not valid" }).waitFor();
  assert.equal((await page.goto(origin + "/console/devices/no-such-device/history")).status(), 404);
  await control("devices-outage");
  assert.equal((await page.goto(origin + "/console/devices/endpoint:browser-a/history")).status(), 503);
  assert.ok(await page.getByRole("alert").isVisible());
  assert.equal(await page.locator(".history-list").count(), 0);
  await control("devices-restore");
  await page.goto(origin + "/console/devices/endpoint:browser-a/history");
  assert.ok(await page.locator(".history-list").isVisible());
  await page.setViewportSize({ width: 320, height: 760 });
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  await page.setViewportSize({ width: 1280, height: 900 });
  console.log("PASS device history: units, denied collection, error evidence, paging, invalid window, unknown device and outage");

  // Persisted predictions: model, horizon, explanation, evidence, unknown, stale, denied and expired.
  await page.goto(origin + "/console/devices/endpoint:browser-a");
  await page.getByRole("link", { name: /View health predictions and evidence/ }).click();
  await heading("Device predictions");
  const records = page.locator(".prediction-list > li");
  assert.equal(await records.count(), 2);
  const unknownRow = records.nth(0), knownRow = records.nth(1);
  assert.equal(await unknownRow.locator(".prediction-risk").first().innerText(), "Unknown");
  assert.equal(await unknownRow.locator(".prediction-risk").first().getAttribute("data-known"), "false");
  assert.doesNotMatch(await unknownRow.innerText(), /0% failure|failure probability/);
  assert.match(await unknownRow.innerText(), /not a healthy result/);
  assert.match(await knownRow.locator(".prediction-risk").first().innerText(), /^12\.5% failure probability$/);
  assert.match(await knownRow.innerText(), /72 hours[\s\S]*model:browser[\s\S]*12 features from 60 samples[\s\S]*Sequence 9/);
  assert.match(await page.locator(".prediction-current").innerText(), /Degraded[\s\S]*12\.5% failure probability/);
  assert.equal(await page.locator(".prediction-current").getByText("Stale prediction").count(), 0);
  await knownRow.getByRole("link", { name: /Open the evidence sample/ }).click();
  await heading("Device history");
  await page.goto(origin + "/console/devices/endpoint:browser-b/predictions");
  const current = page.locator(".prediction-current");
  assert.match(await current.innerText(), /Unknown health[\s\S]*Stale prediction/);
  assert.equal(await current.locator(".prediction-risk").first().innerText(), "Unknown");
  assert.match(await page.locator(".prediction-list").innerText(), /Expired reference/);
  await page.goto(origin + "/console/devices/endpoint:browser-fixture/predictions");
  assert.match(await page.locator(".prediction-current").innerText(), /No assessment has been recorded/);
  assert.match(await page.locator(".condition").innerText(), /Component condition[\s\S]*carries no battery or storage condition/);
  assert.equal(await page.locator(".condition-card[data-kind=\"cpu\"]").count(), 1);
  await control("predictions-denied");
  assert.equal((await page.goto(origin + "/console/devices/endpoint:browser-a/predictions")).status(), 502);
  assert.match(await page.getByRole("alert").innerText(), /Evidence denied/);
  assert.doesNotMatch(await page.locator("main").innerText(), /failure probability|model:browser/);
  await control("predictions-restore");
  await control("devices-outage");
  assert.equal((await page.goto(origin + "/console/devices/endpoint:browser-a/predictions")).status(), 503);
  assert.doesNotMatch(await page.locator("main").innerText(), /failure probability/);
  await control("devices-restore");
  assert.equal((await page.goto(origin + "/console/devices/no-such-device/predictions")).status(), 404);
  await page.goto(origin + "/console/devices/endpoint:browser-a/predictions");
  await page.setViewportSize({ width: 320, height: 760 });
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  await page.screenshot({ path: resolve(artifacts, "predictions-mobile.png"), fullPage: true });
  await page.setViewportSize({ width: 1280, height: 900 });
  console.log("PASS device predictions: model, horizon, explanation, evidence, unknown, stale, expired, denied, outage and unknown device");

  // Federated rounds: participants, dropout, failed aggregation, rejected candidate, denied evidence.
  await page.goto(origin + "/console/devices");
  await page.getByRole("navigation", { name: "Main navigation", exact: true }).getByRole("link", { name: "Federated rounds", exact: true }).click();
  await heading("Federated rounds");
  assert.equal(await page.locator(".federated-rounds > li").count(), 3);
  await page.getByRole("link", { name: "round:browser:rejected", exact: true }).click();
  await heading("round:browser:rejected");
  assert.equal(await page.locator(".federated-outcome-state").getAttribute("data-state"), "rejected");
  const states = Object.fromEntries(await page.locator(".federated-participants > li").evaluateAll(rows => rows.map(row => [row.dataset.device, row.dataset.state])));
  assert.deepEqual(states, { "endpoint:browser-a": "aggregated", "endpoint:browser-b": "aggregated", "endpoint:browser-c": "dropped", "endpoint:browser-d": "ineligible" });
  assert.match(await page.locator("main").innerText(), /Aggregation success is not a promotion[\s\S]*Held-out evaluation failed[\s\S]*roc_auc[\s\S]*Candidate rejected/);
  assert.equal(await page.getByRole("link", { name: "Download candidate artifact" }).count(), 0);
  assert.match(await page.locator(".federated-artifact").innerText(), /Artifact access denied/);
  await page.setViewportSize({ width: 320, height: 760 });
  await fits();
  await page.screenshot({ path: resolve(artifacts, "federated-round-mobile.png"), fullPage: true });
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.goto(origin + "/console/federated/round:browser:short");
  assert.equal(await page.locator(".federated-outcome-state").getAttribute("data-state"), "failed");
  assert.match(await page.locator("main").innerText(), /minimum of 2 participants/);
  assert.equal(await page.locator(".federated-metrics").count(), 0);
  assert.equal((await page.goto(origin + "/console/federated/round:browser:denied")).status(), 502);
  assert.match(await page.getByRole("alert").innerText(), /Evidence denied/);
  assert.doesNotMatch(await page.locator("main").innerText(), /roc_auc|endpoint:browser-a/);
  assert.equal((await page.goto(origin + "/console/federated/round:browser:missing")).status(), 404);
  assert.equal((await page.goto(origin + "/console/federated?after=round:9")).status(), 400);
  console.log("PASS federated rounds: participants, dropout, failed aggregation, failed evaluation, rejected promotion, denied evidence and viewer artifact denial");

  // Diagnostics: a viewer follows status but is offered no action and is refused one.
  await page.goto(origin + "/console/devices/endpoint:browser-a");
  await page.getByRole("link", { name: /Request and follow diagnostics/ }).click();
  await heading("Device diagnostics");
  assert.match(await page.locator("main").innerText(), /No diagnostics for this device/);
  assert.equal(await page.getByRole("button", { name: "Request diagnostic" }).count(), 0);
  assert.equal(await page.locator('main input[name="_csrf"]').count(), 0);
  const viewerSession = await (await context.request.get(origin + "/auth/session")).json();
  const viewerPost = await context.request.post(origin + "/console/devices/endpoint:browser-a/diagnostics", {
    headers: { Origin: origin, "X-CSRF-Token": viewerSession.csrf_token, Accept: "text/html" },
    form: { assignment_id: "console:viewer", probe_id: "storage_health.v1", component_id: "disk:0" }, maxRedirects: 0 });
  assert.equal(viewerPost.status(), 403);
  assert.equal((await page.goto(origin + "/console/devices/no-such-device/diagnostics")).status(), 404);
  console.log("PASS viewer reads diagnostics without request or cancel actions; a viewer request is denied");

  // Viewer cannot inspect audit manifests or edit lifecycle inputs.
  for (const deniedPath of ["/console/devices/endpoint:browser-a/lifecycle", "/console/audit-manifests", "/console/audit-manifests/man:browser:1"]) {
    const resp = await page.goto(origin + deniedPath);
    assert.equal(resp.status(), 403);
    const body = await page.textContent("body");
    assert(body.includes("access denied"), `expected denied state at ${deniedPath}`);
    assert(!body.includes("Save and evaluate lifecycle"));
  }
  const viewerLifecyclePost = await page.request.post(origin + "/console/devices/endpoint:browser-a/lifecycle", {
    headers: { Origin: origin },
    form: { currency: "USD", age_months: "24" }
  });
  assert.equal(viewerLifecyclePost.status(), 403);
  console.log("PASS viewer denied access to lifecycle editor and audit manifest reports");

  await page.setViewportSize({ width: 320, height: 760 });
  for (const name of ["Workspace", "Devices", "Workflows"]) {
    const link = page.getByRole("navigation", { name: "Main navigation", exact: true }).getByRole("link", { name, exact: true });
    assert.ok(await link.isVisible());
    await link.click();
    await heading(name);
    const fits = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
    assert.equal(fits, true, `horizontal overflow on ${name}`);
    assert.ok(await page.getByRole("button", { name: "Sign out", exact: true }).isVisible());
  }
  await page.screenshot({ path: resolve(artifacts, "workflows-narrow.png"), fullPage: true });
  await page.goto(origin + "/console/devices");
  await page.keyboard.press("Tab");
  assert.equal(await page.evaluate(() => document.activeElement.textContent), "Skip to content");
  assert.equal(await page.evaluate(() => getComputedStyle(document.activeElement).outlineStyle), "solid");
  await page.keyboard.press("Enter");
  assert.equal(await page.evaluate(() => document.activeElement.id), "main");
  console.log("PASS 320px navigation, overflow, keyboard skip link and visible focus");

  const denied = await page.goto(origin + "/console/access");
  assert.equal(denied.status(), 403);
  await heading("Access denied");
  await noProtectedContent();
  console.log("PASS direct viewer access to administrator page is denied without bindings");

  await control("expire");
  await control("unknown");
  const expired = await page.goto(origin + "/console/devices/fixture-laptop");
  assert.equal(expired.status(), 403);
  await heading("Sign-in denied");
  await noProtectedContent();
  console.log("PASS server-expired session requires new OIDC authentication and denies unknown account");

  await control("admin");
  await page.goto(origin + "/auth/login?return_to=/console/access");
  await heading("Console access");
  assert.match(await page.locator(".binding-list").innerText(), /viewer:browser/);
  assert.equal(await page.locator('nav a[aria-current="page"]').innerText(), "Console access");
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  await page.goto(origin + "/console/federated/round:browser:rejected");
  assert.equal(await page.getByRole("link", { name: "Download candidate artifact" }).getAttribute("href"), "/console/api/models/candidate:round:browser:rejected/artifact");
  console.log("PASS administrator navigation and protected role listing");

  // Diagnostics: request an allowlisted probe, resubmit, cancel, and follow durable status.
  const diagnostics = origin + "/console/devices/endpoint:browser-a/diagnostics";
  const statusOf = async id => page.locator(`li[data-assignment="${id}"]`).getAttribute("data-status");
  const requestDiagnostic = async probe => {
    await page.goto(diagnostics);
    await heading("Device diagnostics");
    const id = await page.locator('input[name="assignment_id"]').inputValue();
    assert.match(id, /^console:[0-9a-f]{24}$/);
    await page.getByRole("radio", { name: new RegExp(probe) }).check();
    await page.getByRole("button", { name: "Request diagnostic" }).click();
    await page.getByRole("status").waitFor();
    return id;
  };
  const first = await requestDiagnostic("Recent system errors");
  assert.equal(page.url(), diagnostics + "?notice=requested");
  assert.match(await page.getByRole("status").innerText(), /Diagnostic requested/);
  assert.equal(await statusOf(first), "pending");
  assert.match(await page.locator(`li[data-assignment="${first}"]`).innerText(), /system_errors\.v1 \(Last 3600 seconds, at most 64 events\)/);
  // Reloading after the redirect never resubmits; a replayed form queues nothing new.
  await page.reload();
  assert.equal(await page.locator("li[data-assignment]").count(), 1);
  const adminSession = await (await context.request.get(origin + "/auth/session")).json();
  const replay = await context.request.post(diagnostics, { headers: { Origin: origin, Accept: "text/html" }, maxRedirects: 0,
    form: { _csrf: adminSession.csrf_token, assignment_id: first, probe_id: "system_errors.v1", lookback_seconds: "3600", max_entries: "64" } });
  assert.equal(replay.status(), 303);
  assert.equal(replay.headers().location, "/console/devices/endpoint:browser-a/diagnostics?notice=already-requested");
  const shell = await context.request.post(diagnostics, { headers: { Origin: origin, Accept: "text/html" }, maxRedirects: 0,
    form: { _csrf: adminSession.csrf_token, assignment_id: "console:shell", probe_id: "powershell", command: "whoami" } });
  assert.equal(shell.status(), 400);
  await page.reload();
  assert.equal(await page.locator("li[data-assignment]").count(), 1);
  await page.locator(`li[data-assignment="${first}"]`).getByRole("button", { name: "Cancel diagnostic" }).click();
  await page.getByRole("status").waitFor();
  assert.match(await page.getByRole("status").innerText(), /cancelled before the device received it/);
  assert.equal(await statusOf(first), "cancelled");
  assert.equal(await page.locator(`li[data-assignment="${first}"]`).getByRole("button", { name: "Cancel diagnostic" }).count(), 0);

  const running = await requestDiagnostic("Storage health");
  await control("diagnostic-lease");
  await page.reload();
  assert.equal(await statusOf(running), "leased");
  await page.locator(`li[data-assignment="${running}"]`).getByRole("button", { name: "Cancel diagnostic" }).click();
  await page.getByRole("status").waitFor();
  assert.equal(await statusOf(running), "cancel_requested");

  const failing = await requestDiagnostic("Storage health");
  await control("diagnostic-fail");
  await page.reload();
  assert.equal(await statusOf(failing), "failed");
  assert.match(await page.locator(`li[data-assignment="${failing}"]`).innerText(), /A failed probe is not a device fault finding/);
  const late = await requestDiagnostic("Storage health");
  await control("diagnostic-late");
  await page.reload();
  assert.equal(await statusOf(late), "succeeded");
  assert.match(await page.locator(`li[data-assignment="${late}"]`).innerText(), /Reported after deadline[\s\S]*ref:browser:late/);
  const finishedCancel = await context.request.post(`${diagnostics}/${failing}/cancel`, { headers: { Origin: origin, Accept: "text/html" }, maxRedirects: 0,
    form: { _csrf: adminSession.csrf_token } });
  assert.equal(finishedCancel.status(), 409);
  assert.match(await finishedCancel.text(), /already finished/);
  await page.setViewportSize({ width: 320, height: 760 });
  await page.reload();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, "diagnostics overflow at 320px");
  await page.screenshot({ path: resolve(artifacts, "diagnostics-mobile.png"), fullPage: true });
  await page.setViewportSize({ width: 1280, height: 900 });
  console.log("PASS admin requests, resubmits, cancels and follows diagnostics: pending, cancelled, cancel requested, failed probe and late report");

  // Admin lifecycle analysis & validated inputs + audit manifest verification workflow (#125 WEB09).
  const sparseResp = await page.goto(origin + "/console/devices/endpoint:browser-b/lifecycle");
  assert.equal(sparseResp.status(), 200);
  const sparseText = await page.textContent("body");
  assert(sparseText.includes("insufficient_evidence"));
  assert(sparseText.includes("Not assessed"));
  assert(sparseText.includes("Insufficient evidence"));
  assert(!sparseText.includes("0.0%"));
  assert(!sparseText.includes("0.00 kg CO2e"));
  assert(!sparseText.includes("0.0 months"));

  await page.goto(origin + "/console/devices/endpoint:browser-a");
  await page.getByRole("link", { name: /Inspect audit reports and edit lifecycle inputs/ }).click();
  await page.waitForURL(origin + "/console/devices/endpoint:browser-a/lifecycle");

  // Invalid inputs render 400 with submitted form text preserved.
  await page.getByLabel("Currency (3 uppercase letters, e.g. USD)").fill("12");
  await page.getByLabel("Device age (months)").fill("-5");
  await page.getByLabel("Repair cost (major currency units)").fill("badcost");
  const badSavePromise = page.waitForResponse(r => r.url().endsWith("/console/devices/endpoint:browser-a/lifecycle") && r.request().method() === "POST");
  await page.getByRole("button", { name: "Save and evaluate lifecycle" }).click();
  const badSaveResp = await badSavePromise;
  assert.equal(badSaveResp.status(), 400);
  const badText = await page.textContent("body");
  assert(badText.includes("Submitted lifecycle inputs were rejected"));
  assert.equal(await page.getByLabel("Device age (months)").inputValue(), "-5");
  assert.equal(await page.getByLabel("Repair cost (major currency units)").inputValue(), "badcost");

  // Valid inputs persist across PRG redirect and full browser reload, evaluating real metrics and provenance.
  await page.getByLabel("Currency (3 uppercase letters, e.g. USD)").fill("USD");
  await page.getByLabel("Device age (months)").fill("24");
  await page.getByLabel("Repair cost (major currency units)").fill("120");
  await page.getByLabel("Upgrade cost (major currency units)").fill("160");
  await page.getByLabel("Replacement cost (major currency units)").fill("900");
  await page.getByLabel("Stored telemetry audit evidence").selectOption("ev:browser:tel");
  await page.getByLabel("Stored prediction audit evidence").selectOption("ev:browser:pred");
  await page.getByLabel("Diagnostic audit evidence IDs (comma-separated, optional)").fill("ev:browser:diag");
  await page.getByLabel("Longevity lookback window (days, 1–180)").fill("30");
  await page.getByLabel("Scenario action").selectOption("repair");
  await page.getByLabel("Device class").fill("laptop");
  await page.getByLabel("Part category (for repair or upgrade)").fill("storage");
  await page.getByLabel("Grid region").fill("test");
  await page.getByLabel("Assessment horizon (months)").fill("24");
  await page.getByLabel("Current annual energy (kWh/year)").fill("50");
  await page.getByLabel("Replacement annual energy (kWh/year)").fill("40");
  await Promise.all([
    page.waitForURL(origin + "/console/devices/endpoint:browser-a/lifecycle?saved=1"),
    page.getByRole("button", { name: "Save and evaluate lifecycle" }).click()
  ]);
  await page.reload({ waitUntil: "networkidle" });
  assert.equal(await page.getByLabel("Currency (3 uppercase letters, e.g. USD)").inputValue(), "USD");
  assert.equal(await page.getByLabel("Device age (months)").inputValue(), "24");
  assert.equal(await page.getByLabel("Repair cost (major currency units)").inputValue(), "120");
  assert.equal(await page.getByLabel("Replacement cost (major currency units)").inputValue(), "900");
  assert.equal(await page.getByLabel("Device class").inputValue(), "laptop");

  const fullText = await page.textContent("body");
  assert(fullText.includes("lifecycle-policy.v1"));
  assert(fullText.includes("device-sustainability.v1"));
  assert(fullText.includes("82.3%"));
  assert(fullText.includes("conservative range"));
  assert(fullText.includes("device-longevity.v1"));
  assert(fullText.includes("80% nominal coverage"));
  assert(fullText.includes("ev:browser:tel"));
  assert(fullText.includes("man:browser:1"));
  assert(fullText.includes("integrity_only"));
  assert(fullText.includes("not_established"));
  await page.screenshot({ path: resolve(artifacts, "lifecycle-desktop.png"), fullPage: true });

  await page.setViewportSize({ width: 320, height: 760 });
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), "lifecycle 320px overflow");
  await page.screenshot({ path: resolve(artifacts, "lifecycle-mobile.png"), fullPage: true });
  await page.setViewportSize({ width: 1280, height: 900 });

  // Audit manifest index & detail pages, including live tampered digest_mismatch state.
  await page.goto(origin + "/console/audit-manifests");
  const manifestsText = await page.textContent("body");
  assert(manifestsText.includes("man:browser:1"));
  assert(manifestsText.includes("man:browser:tampered"));
  await page.getByRole("link", { name: "man:browser:1" }).click();
  await page.waitForURL(origin + "/console/audit-manifests/man:browser:1");
  const man1Text = await page.textContent("body");
  assert(man1Text.includes("verified"));
  assert(man1Text.includes("ev:browser:pred"));
  assert(man1Text.includes("device-audit.health-rules.v1") || man1Text.includes("health-rules.v1"));

  await page.goto(origin + "/console/audit-manifests/man:browser:tampered");
  const tamperText = await page.textContent("body");
  assert(tamperText.includes("digest_mismatch"));
  assert(tamperText.includes("Verification failed"));

  // #129: the detail page calls the real verification route and shows distinct
  // states. The browser test controller mounts no chain verifier, so the unmocked
  // call must report that honestly instead of inventing a verdict.
  await page.goto(origin + "/console/audit-manifests/man:browser:1");
  const chainResult = page.locator("[data-chain-verify-result]");
  await chainResult.locator("[data-verdict]").first().waitFor();
  assert.equal(await chainResult.locator(".device-status").getAttribute("data-verdict"), "http-404");
  assert.match(await chainResult.innerText(), /Manifest or verifier not found/);
  assert.doesNotMatch(await chainResult.innerText(), /Finalized and verified/);
  const verifyPath = url => decodeURIComponent(new URL(url).pathname) === "/console/api/audit-manifests/man:browser:1/anchor/verification";
  const report = (verdict, reason, extra = {}) => ({
    schema_version: "device-audit.audit-receipt-verification.v1", deployment_id: "dep", manifest_id: "man:browser:1",
    commitment_id: "c".repeat(64), checked_at: "2026-11-29T12:00:00Z", verdict, reason, evidence_status: "verified",
    anchor_state: "unverified", adapter_id: "base-sepolia", transaction_reference: null, chain_commitment_sha256: null,
    finality_verified_at: null, scope: "integrity_only", endpoint_truthfulness: "not_established",
    references: [{ reference_id: "ev:browser:tel", schema_version: "s", status: "verified", reason: "" }], ...extra,
  });
  const cases = [
    ["verified", "Finalized and verified", "current", report("verified", "finalized", { anchor_state: "finalized", transaction_reference: "0x" + "ab".repeat(32), chain_commitment_sha256: "d".repeat(64), finality_verified_at: "2026-11-29T12:00:00Z" })],
    ["pending", "Pending finality", "blocked", report("pending", "not_finalized")],
    ["reverted", "Reverted", "denied", report("reverted", "reorganized")],
    ["wrong_digest", "Digest mismatch", "denied", report("wrong_digest", "chain_commitment_differs")],
    ["wrong_chain", "Wrong chain or contract", "denied", report("wrong_chain", "deployment_unverified")],
    ["evidence_missing", "Evidence missing", "denied", report("evidence_missing", "record_missing", { evidence_status: "evidence_missing" })],
    ["evidence_expired", "Evidence expired", "denied", report("evidence_expired", "retention_ended", { evidence_status: "evidence_expired" })],
    ["evidence_invalid", "Evidence invalid", "denied", report("evidence_invalid", "bad_signature", { evidence_status: "invalid_signature" })],
    ["unverified", "Not verified", "blocked", report("unverified", "node_unreachable")],
  ];
  const seenLabels = new Set();
  for (const [verdict, label, state, body] of cases) {
    await page.route(verifyPath, route => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(body) }));
    await page.getByRole("button", { name: "Verify now" }).click();
    await page.locator(`[data-chain-verify-result] [data-verdict="${verdict}"]`).waitFor();
    const text = await chainResult.innerText();
    assert.ok(text.includes(label), `${verdict} label`);
    assert.equal(await chainResult.getAttribute("data-state"), state);
    assert.ok(text.includes("integrity_only") && text.includes("not_established"));
    assert.doesNotMatch(text, /private|signing_key|-----BEGIN/i);
    seenLabels.add(label);
  }
  assert.equal(seenLabels.size, cases.length, "each verdict has a distinct label");
  await page.unroute(verifyPath);
  await page.route(verifyPath, route => route.abort());
  await page.getByRole("button", { name: "Verify now" }).click();
  await page.locator('[data-chain-verify-result] [data-verdict="network-error"]').waitFor();
  await page.unroute(verifyPath);
  await page.setViewportSize({ width: 320, height: 760 });
  await fits();
  await page.setViewportSize({ width: 1280, height: 900 });
  console.log("PASS chain verification panel: unmounted verifier, nine distinct verdict states and network failure");
  console.log("PASS admin lifecycle analysis, validated inputs, refresh persistence, null/uncertainty preservation and audit manifest verification");

  const logoutRequest = page.waitForRequest(request => request.url().endsWith("/auth/logout"));
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  assert.equal(await (await logoutRequest).headerValue("origin"), origin);
  await heading("Signed out");
  assert.equal((await context.request.get(origin + "/auth/session")).status(), 401);
  await noProtectedContent();
  await control("unknown");
  await page.goBack();
  await heading("Sign-in denied");
  await noProtectedContent();
  console.log("PASS CSRF-protected logout revokes session; browser Back revalidates without cached content");

  await control("viewer");
  await page.goto(origin + "/auth/login");
  await heading("Workspace");
  await control("outage");
  const unavailable = await page.goto(origin + "/console/devices/fixture-laptop");
  assert.equal(unavailable.status(), 503);
  await heading("Sign-in service unavailable");
  await noProtectedContent();
  await control("restore");
  console.log("PASS auth-store outage fails closed with a recoverable public error");

  await page.clock.install();
  await page.goto(origin + "/console");
  await heading("Workspace");
  await page.clock.fastForward(16 * 60 * 1000);
  await heading("Session expired");
  await noProtectedContent();
  console.log("PASS local expiry timer clears protected content and offers sign-in");

  const noJS = await browser.newContext({ ignoreHTTPSErrors: true, javaScriptEnabled: false });
  const basicPage = await noJS.newPage();
  await basicPage.goto(origin + "/auth/login?return_to=/console/devices");
  await basicPage.getByRole("heading", { name: "Devices", exact: true }).waitFor();
  await basicPage.getByRole("link", { name: "endpoint:browser-b", exact: true }).click();
  await basicPage.getByRole("heading", { name: "endpoint:browser-b", exact: true }).waitFor();
  assert.match(await basicPage.locator(".sensor-list").innerText(), /Sensor unavailable/);
  await basicPage.goto(origin + "/console/devices?fixture=live");
  await basicPage.getByRole("link", { name: "Operations laptop", exact: true }).click();
  await basicPage.getByRole("heading", { name: "Operations laptop", exact: true }).waitFor();
  assert.match(await basicPage.locator(".sensor-list").innerText(), /Sensor unavailable/);
  await basicPage.getByRole("link", { name: "Read error", exact: true }).click();
  assert.ok(await basicPage.getByRole("alert").isVisible());
  await basicPage.getByRole("link", { name: "Load ready fixture", exact: true }).click();
  assert.ok(await basicPage.locator(".sensor-list").isVisible());
  await basicPage.getByRole("navigation", { name: "Main navigation", exact: true }).getByRole("link", { name: "Workflows", exact: true }).click();
  await basicPage.getByRole("heading", { name: "Workflows", exact: true }).waitFor();
  await basicPage.getByRole("button", { name: "Sign out", exact: true }).click();
  await basicPage.getByRole("heading", { name: "Signed out", exact: true }).waitFor();
  assert.equal((await noJS.request.get(origin + "/auth/session")).status(), 401);
  await noJS.close();
  console.log("PASS login, protected navigation and form logout without JavaScript");
  assert.deepEqual(errors, [], "browser JavaScript errors");
  console.log(`Browser: ${browser.version()}; screenshots: ${artifacts}`);
} finally {
  await browser.close();
}
