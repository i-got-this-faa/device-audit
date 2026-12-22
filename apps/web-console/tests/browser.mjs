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
  if (await page.locator('[data-console-chrome="ready"]').count()) await ready();
};
const deviceView = async name => {
  await page.locator('nav[aria-label="Device views"] a[aria-current="page"]').filter({ hasText: name }).waitFor();
  await ready();
};
const ready = () => page.locator("main > [aria-busy='false']").waitFor();
const goView = url => {
  const view = new URL(url, origin);
  view.pathname = "/console/api/views" + view.pathname.slice("/console".length);
  return context.request.get(view.href, { maxRedirects: 0, headers: { Accept: "application/json" } });
};
const openView = async url => {
  const response = await page.goto(url);
  assert.equal(response.status(), 200);
  await ready();
};
const checkView = async (url, status) => {
  assert.equal((await goView(url)).status(), status, url);
  await openView(url);
};
const signIn = () => page.getByRole("link", { name: "Continue with GitHub", exact: true }).click();
const noProtectedContent = async () => {
  assert.equal(await page.locator("[data-protected]").count(), 0);
  assert.doesNotMatch(await page.locator("body").innerText(), /viewer:browser|admin:browser|unknown:private|Operations laptop|Stores workstation|endpoint:browser/);
  assert.equal(await page.locator('input[name="_csrf"]').count(), 0);
};

try {
  for (const path of ["/console", "/console/devices", "/console/devices/fixture-laptop", "/console/workflows", "/console/access"]) {
    const response = await goView(path);
    assert.equal(response.status(), 401);
    assert.doesNotMatch(await response.text(), /viewer:browser|admin:browser|_csrf/);
  }
  assert.equal((await context.request.get(origin + "/auth/login?return_to=https://other.invalid")).status(), 400);
  console.log("PASS unauthenticated view APIs and login return path guards");

  assert.equal((await page.goto(origin + "/console/devices")).status(), 200);
  await heading("Sign in to Device Audit");
  await noProtectedContent();
  await signIn();
  await ready();
  await heading("Devices");
  assert.equal(page.url(), origin + "/console/devices");
  assert.match(await page.locator(".account, [aria-label='Account menu']").filter({ visible: true }).innerText(), /viewer:browser/);
  assert.equal(await page.locator('nav[aria-label="Main navigation"] a[aria-current="page"]').filter({ visible: true }).innerText(), "Devices");
  assert.equal(await page.getByRole("navigation", { name: "Main navigation", exact: true }).getByRole("link", { name: "Admin", exact: true }).count(), 0);
  assert.equal(await page.locator("body").evaluate(el => getComputedStyle(el).fontFamily.includes("Segoe UI")), true);
  assert.equal((await context.cookies()).find(c => c.name === "__Host-device-audit-session").httpOnly, true);
  assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);
  await page.screenshot({ path: resolve(artifacts, "devices-desktop.png"), fullPage: true });
  console.log("PASS real TLS OIDC/PKCE callback returns to requested protected page");

  await page.getByRole("link", { name: "Fleet assistant", exact: true }).click();
  await page.getByRole("heading", { name: "Fleet assistant", exact: true }).waitFor();
  await page.getByRole("button", { name: "How many devices are offline?", exact: true }).click();
  await page.getByRole("button", { name: "Ask assistant", exact: true }).click();
  await page.getByText("The fixture fleet has 3 devices.", { exact: true }).waitFor();
  await page.getByRole("link", { name: "Check the device list", exact: true }).waitFor();
  console.log("PASS fleet assistant submits a CSRF-protected question and shows a source link");
  assert.equal(await page.getByLabel("Send recent aggregate peripheral survey trends to the provider").count(), 0);
  const assistantQuestion = page.getByLabel("Question", { exact: true });
  const askAssistant = page.getByRole("button", { name: "Ask assistant", exact: true });
  async function assistantPayload(question) {
    await assistantQuestion.fill(question);
    const sent = page.waitForRequest(req => req.method() === "POST" && req.url() === origin + "/console/api/assistant");
    await askAssistant.click();
    const data = (await sent).postDataJSON();
    await page.getByText(question, { exact: true }).waitFor();
    await askAssistant.waitFor();
    return data;
  }
  const followUp = await assistantPayload("Which ones?");
  assert.equal(followUp.previous_question, "How many devices are offline?");
  const deviceSelector = page.getByLabel("Device ID (optional)", { exact: true });
  await deviceSelector.fill("endpoint:not-enrolled");
  await assistantQuestion.fill("What is this device?");
  await askAssistant.click();
  await page.getByText(/That device wasn’t found/).waitFor();
  await deviceSelector.fill("endpoint:browser-a");
  await page.getByText(/That device wasn’t found/).waitFor({ state: "hidden" });
  const selected = await assistantPayload("What were its diagnostic results?");
  assert.equal(selected.device_id, "endpoint:browser-a");
  assert.equal(selected.previous_question, undefined);
  await page.getByRole("link", { name: "Diagnostic status", exact: true }).waitFor();
  await page.getByRole("checkbox", { name: "Use my previous question for follow-ups" }).uncheck();
  assert.equal((await assistantPayload("What about its history?")).previous_question, undefined);
  console.log("PASS fleet assistant scopes follow-ups, offers opt-out and links to device diagnostics");
  await page.getByLabel("Device ID (optional)", { exact: true }).fill("");
  await page.getByRole("checkbox", { name: "Include the fleet reliability report" }).check();
  assert.equal((await assistantPayload("What’s the observed fleet reliability?")).include_reliability, true);
  await page.getByRole("link", { name: "Fleet reliability report", exact: true }).waitFor();
  console.log("PASS fleet assistant attaches an authorized reliability aggregate");
  await page.goto(origin + "/console/devices/endpoint:browser-a");
  await ready();
  assert.equal(await page.locator('a[href^="/console/assistant"]').count(), 1, "device detail must show only one Assistant CTA");
  assert.equal(await page.getByRole("link", { name: "Ask the assistant", exact: true }).count(), 0);
  await page.locator(".component-list").getByText("ABC-123", { exact: true }).waitFor();
  assert.equal(
    await page.locator(".component-list").getByRole("link", { name: "Find price", exact: true }).getAttribute("href"),
    "/console/part-prices?maker=Dell&model=ABC-123&device_id=endpoint%3Abrowser-a",
  );
  assert.equal(await page.locator('[data-device-pricing="true"]').getByRole("button", { name: /^Price \d+ unpriced part/ }).count(), 0);
  const viewerDisabledFleet = origin + "/console/api/part-prices/fleet";
  const isFleetPricesAPI = url => url.origin + url.pathname === viewerDisabledFleet;
  await page.route(isFleetPricesAPI, route => route.fulfill({ status: 503, json: { reason: "disabled" } }));
  await page.reload();
  await ready();
  // The estimate loads after the page is ready; wait for the error before reading the bar.
  await page.locator('[data-device-pricing="true"] [role="alert"]').waitFor();
  const viewerEstimateBar = await page.locator('[data-device-pricing="true"]').innerText();
  assert.match(viewerEstimateBar, /Ask your Device Audit admin/);
  assert.doesNotMatch(viewerEstimateBar, /setup\.sh|DEVICE_AUDIT_PART_PRICES_API_KEY/);
  await page.unroute(isFleetPricesAPI);
  await page.getByRole("link", { name: "Fleet assistant", exact: true }).click();
  await page.getByRole("button", { name: "Why should this device be repaired?", exact: true }).waitFor();
  assert.equal(await page.getByLabel("Device ID (optional)", { exact: true }).inputValue(), "endpoint:browser-a");
  assert.equal((await assistantPayload("Explain this device for me.")).device_id, "endpoint:browser-a");
  await page.getByText("(observed", { exact: false }).first().waitFor();
  console.log("PASS fleet assistant opens from a device page with a single context-aware CTA, device questions and labelled sources");


  await page.getByRole("navigation", { name: "Main navigation", exact: true }).getByRole("link", { name: "Costs", exact: true }).click();
  await page.getByText("Find a replacement part price", { exact: true }).waitFor();
  assert.equal(await page.locator('[data-part-prices-disclaimer="true"]').count(), 1, "Part prices page must show one compact disclaimer");
  assert.equal(await page.getByText(/Compare listings in the market where you buy|Market estimates for the memory and storage part numbers/).count(), 0);
  await page.getByRole("link", { name: "Pricing details", exact: true }).click();
  await page.locator("#part-prices-details").waitFor();
  await page.getByRole("link", { name: "Hide details", exact: true }).click();
  await page.locator("#part-prices-details").waitFor({ state: "hidden" });
  await page.getByLabel("Manufacturer", { exact: true }).fill("Dell");
  await page.getByLabel("Public part number", { exact: true }).fill("ABC-123");
  await page.getByLabel("Market", { exact: true }).selectOption("IN");
  const findPrices = page.getByRole("button", { name: "Find prices", exact: true });
  assert.equal(await findPrices.isDisabled(), true);
  await page.getByRole("checkbox", { name: /This is a public part number/ }).check();
  await findPrices.click();
  await page.getByText(/Retailer pages via Firecrawl.*INR/).waitFor();
  await page.getByText(/Seller lists in stock/).waitFor();
  assert.equal(await page.getByText(/These are listings, not checkout quotes|Listing prices only\./).count(), 0, "redundant result disclaimers must be absent");
  await page.getByText("Parts in your fleet", { exact: true }).waitFor();
  await page.getByRole("cell", { name: "KINGSTON KVR32S22S8/16", exact: true }).waitFor();
  await page.getByText(/^Typical price .*3,200\.00 \(most listings .*3,100\.00.*3,300\.00\)$/).waitFor();
  await page.getByText("Not priced", { exact: true }).waitFor();
  assert.equal(await page.getByRole("button", { name: /^Price \d+ part/ }).count(), 0);
  assert.equal(await page.getByRole("link", { name: "Dell ABC-123 fan", exact: true }).getAttribute("href"), "https://seller.example/offer");
  console.log("PASS part price lookup requires opt-in and displays retailer provenance");

  await openView(origin + "/console");
  await heading("Needs action");
  // All three devices are current with no hardware condition: the queue is
  // empty and says so without claiming they are healthy.
  assert.match(await page.locator("#dashboard-devices").innerText(), /No offline or flagged devices, but 3 of 3 active devices have not reported hardware condition yet\./);
  assert.match(await page.locator('[data-slot="section-cards"]').innerText(), /Enrolled devices[\s\S]*3 \/ 3[\s\S]*reporting of enrolled[\s\S]*1 sends fixture telemetry/);
  assert.doesNotMatch(await page.locator('[data-slot="section-cards"]').innerText(), /Fleet CPU average|Audit snapshot/);
  for (const width of [1280, 320]) {
    await page.setViewportSize({ width, height: 900 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, `workspace overflow at ${width}px`);
  }
  await page.screenshot({ path: resolve(artifacts, "workspace-narrow.png"), fullPage: true });
  await page.setViewportSize({ width: 1280, height: 900 });
  console.log("PASS workspace fleet status: counts, worst-first roster, fixture and unknown-health notices at 1280 and 320px");

  const fits = async () => assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, `horizontal overflow at ${page.url()}`);
  const freshness = async () => Object.fromEntries(await page.locator(".device-list tbody tr").evaluateAll(rows => rows.map(row => [row.querySelector("a").textContent, row.querySelector(".device-status").dataset.state])));
  await checkView(origin + "/console/devices", 200);
  assert.equal(await page.locator(".fixture-context").count(), 0, "enrolled inventory must not carry the fixture catalogue banner");
  assert.equal(await page.getByRole("link", { name: "Fixture examples", exact: true }).count(), 0, "production Devices list must not offer Fixture examples CTA");
  assert.doesNotMatch(await page.locator("main > header").innerText(), /\bEvaluated \d{4}-\d{2}-\d{2}/, "static Evaluated UTC clock must be replaced");
  const updatedLabel = page.locator('[data-inventory-updated="true"]');
  await updatedLabel.getByText(/Last updated/i).waitFor();
  assert.ok(Date.parse((await updatedLabel.locator("time").getAttribute("datetime")) ?? ""), "last updated time must carry a valid RFC 3339 dateTime");
  assert.deepEqual(await freshness(), { "endpoint:browser-a": "current", "endpoint:browser-b": "current", "endpoint:browser-fixture": "current" });
  const enrolledHeaders = page.getByRole("table", { name: "Enrolled devices" });
  for (const col of ["Condition", "Model", "Group"]) {
    await enrolledHeaders.getByRole("columnheader", { name: col, exact: true }).waitFor();
  }
  const browserARow = page.locator(".device-list tbody tr").filter({ hasText: "endpoint:browser-a" });
  assert.match(await browserARow.innerText(), /HP EliteBook 840 G8/);
  assert.match(await browserARow.innerText(), /group:west/);
  const fixtureRow = page.locator(".device-list tbody tr").filter({ hasText: "endpoint:browser-fixture" });
  assert.equal(await fixtureRow.locator(".fixture-badge").innerText(), "Fixture source");
  assert.equal(await browserARow.locator(".fixture-badge").count(), 0);
  await control("stale-b");
  await page.reload();
  await ready();
  assert.deepEqual(await freshness(), { "endpoint:browser-a": "current", "endpoint:browser-b": "stale", "endpoint:browser-fixture": "current" });
  await control("offline-b");
  await page.reload();
  await ready();
  assert.deepEqual(await freshness(), { "endpoint:browser-a": "current", "endpoint:browser-b": "offline", "endpoint:browser-fixture": "current" });
  const enrolledTable = page.getByRole("table", { name: "Enrolled devices" });
  assert.match(await enrolledTable.innerText(), /\b16 min ago\b/);
  assert.doesNotMatch(await enrolledTable.innerText(), /before evaluation/);
  const statusStyle = async label => enrolledTable.getByText(label, { exact: true }).first().evaluate((status) => ({
    color: getComputedStyle(status).color,
    marker: getComputedStyle(status, "::before").content,
  }));
  const currentStatus = await statusStyle("Current");
  const offlineStatus = await statusStyle("Offline");
  assert.equal(currentStatus.marker, "none");
  assert.equal(offlineStatus.marker, "none");
  assert.notEqual(currentStatus.color, offlineStatus.color);
  for (const width of [1280, 320]) {
    await page.setViewportSize({ width, height: 900 });
    await openView(origin + "/console/devices");
    await fits();
    await page.getByRole("link", { name: "endpoint:browser-b", exact: true }).click();
    await heading("endpoint:browser-b");
    await fits();
    assert.match(await page.locator(".state-warning").first().innerText(), /Offline: .*historical; current device condition is unknown/);
    assert.doesNotMatch(await page.locator('[data-slot="section-cards"]').innerText(), /\bSequence\b/, "Sequence KPI must be demoted behind disclosure");
    const subsystems = page.locator("[data-device-subsystems]");
    assert.ok(await subsystems.locator('[data-subsystem="cpu"]').getByText("0%", { exact: true }).isVisible());
    for (const [label, value] of [
      ["Memory (RAM)", "7.05"],
      ["Disk space", "24.69"],
    ]) {
      assert.ok(await subsystems.getByText(label, { exact: true }).locator("..").getByText(value + "%", { exact: true }).isVisible());
    }
    // No battery tile when the device has no battery reading, and no repeated sensors in Measurements.
    assert.equal(await subsystems.locator('[data-subsystem="battery"]').count(), 0, "device without battery reading must not render a Battery tile");
    assert.equal(await subsystems.getByText("Thermal", { exact: true }).count(), 0);
    const sensors = page.locator(".sensor-list");
    for (const repeated of ["CPU utilization", "Memory utilization", "Disk space used", "Temperature"]) {
      assert.equal(await sensors.getByText(repeated, { exact: true }).count(), 0, `${repeated} must not be repeated in Measurements`);
    }
    assert.equal((await sensors.locator("div").filter({ hasText: "Network latency" }).locator(".sensor-unit").innerText()).trim(), "ms");
    assert.match(await sensors.locator("div").filter({ hasText: "Battery charge" }).innerText(), /Unknown[\s\S]*Sensor unavailable/);
    await page.screenshot({ path: resolve(artifacts, `enrolled-offline-detail-${width}.png`), fullPage: true });
  }
  await page.setViewportSize({ width: 1280, height: 900 });
  await control("devices-outage");
  for (const path of ["/console/devices", "/console/devices/endpoint:browser-a"]) {
    await checkView(origin + path, 503);
    assert.ok(await page.locator('[role="alert"]:not(#__next-route-announcer__)').getByText("Device data could not be loaded").isVisible());
    assert.equal(await page.locator(".sensor-list, .device-list, .device-status, .fixture-context").count(), 0);
  }
  await page.screenshot({ path: resolve(artifacts, "enrolled-outage-1280.png"), fullPage: true });
  await control("devices-restore");
  await checkView(origin + "/console/devices/endpoint:missing", 404);
  console.log("PASS enrolled inventory freshness: one stopped device turns stale then offline; units, missing reasons, fixture source, outage and 320px layout");
  const fixtureNotice = async () => {
    const note = page.locator(".fixture-context");
    await note.getByText("Fixture data", { exact: true }).waitFor();
    assert.match(await note.innerText(), /Synthetic samples/);
    await note.getByText(fixtures.fixed_time, { exact: true }).waitFor({ state: "visible" });
  };
  // Both the renderer and browser use the same named fixture catalogue.
  for (const width of [1280, 640, 320]) {
    await page.setViewportSize({ width, height: 900 });
    for (const scenario of fixtures.scenarios) {
      const path = `/console/devices?fixture=${scenario.name}`;
      await checkView(origin + path, scenario.state === "error" ? 503 : 200);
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
        if (width >= 768) {
          assert.equal(await page.locator('nav[aria-label="Main navigation"] a[aria-current="page"]').innerText(), "Devices");
        }
        const sensors = page.locator(".sensor-list");
        if (id === "fixture-laptop") {
          assert.equal(await sensors.locator("div").filter({ hasText: "CPU utilization" }).locator(".sensor-value").innerText(), "0");
          for (const reason of ["Sensor unavailable", "Collection permission denied", "Collection failed"]) {
            assert.ok(await sensors.getByText(reason, { exact: false }).isVisible());
          }
          assert.equal(await sensors.getByText("Sensor does not apply", { exact: false }).count(), 0);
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
          assert.doesNotMatch(await page.locator("main").innerText(), /Not reported in this sample/);
        }
        if (device.state === "offline") assert.match(await page.locator(".state-warning").innerText(), /historical.*current device condition is unknown/);
        await page.getByRole("link", { name: "Back to device list", exact: false }).click();
        await page.waitForURL(origin + path);
      }
      if (["loading", "error", "empty"].includes(scenario.state)) {
        assert.equal(await page.locator(".sensor-list, .device-list").count(), 0);
        await page.screenshot({ path: resolve(artifacts, `devices-${scenario.name}-${width}.png`), fullPage: true });
        await checkView(`${origin}/console/devices/fixture-laptop?fixture=${scenario.name}`, scenario.state === "error" ? 503 : 200);
        await fixtureNotice();
        await fits();
        assert.equal(await page.locator(".sensor-list").count(), 0);
        await page.getByRole("link", { name: scenario.state === "empty" ? "Open populated fixture" : "Load ready fixture", exact: true }).click();
        await fixtureNotice();
        await page.locator(scenario.state === "empty" ? ".device-list" : ".sensor-list").waitFor();
      }
    }
  }
  await openView(origin + "/console/devices/fixture-laptop?fixture=live");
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
    await checkView(origin + path, 404);
    await fixtureNotice();
    assert.equal(await page.locator(".sensor-list, .device-list").count(), 0);
  }
  await openView(origin + "/console/devices?fixture=offline");
  await page.getByRole("link", { name: "Stores workstation", exact: true }).click();
  await page.waitForURL(origin + "/console/devices/fixture-offline?fixture=offline");
  await heading("Stores workstation");
  await page.goBack();
  await page.waitForURL(origin + "/console/devices?fixture=offline");
  await heading("Devices");
  await fixtureNotice();
  console.log("PASS invalid fixture/device selections and browser Back preserve explicit fixture state");

  // Persisted history: units, denial, error evidence, pagination and failure states.
  await openView(origin + "/console/devices/endpoint:browser-a");
  await page.getByRole("navigation", { name: "Device views" }).getByRole("link", { name: "History", exact: true }).click();
  await deviceView("History");
  const sampleDetails = () => page.getByRole("button", { name: /^Measurements and evidence for / }).first();
  const sampleSheet = page.getByRole("dialog");
  await sampleDetails().click();
  assert.match(await sampleSheet.innerText(), /\d%/);
  await page.keyboard.press("Escape");
  await sampleSheet.waitFor({ state: "hidden" });
  await page.getByRole("link", { name: /Next page/ }).click();
  await sampleDetails().click();
  assert.match(await sampleSheet.innerText(), /Collection permission was denied for Temperature/);
  assert.match(await page.locator(".log-refs").innerText(), /log:system: 512 bytes/);
  await page.keyboard.press("Escape");
  await openView(origin + "/console/devices/endpoint:browser-a/history?from=2026-01-01T00:00:00Z&to=2026-06-01T00:00:00Z");
  await page.getByRole("heading", { name: "History selection is not valid" }).waitFor();
  await checkView(origin + "/console/devices/no-such-device/history", 404);
  await control("devices-outage");
  await checkView(origin + "/console/devices/endpoint:browser-a/history", 503);
  assert.ok(await page.locator('[role="alert"]:not(#__next-route-announcer__)').isVisible());
  assert.equal(await page.locator(".history-list").count(), 0);
  await control("devices-restore");
  await openView(origin + "/console/devices/endpoint:browser-a/history");
  assert.ok(await page.locator(".history-list").isVisible());
  await page.setViewportSize({ width: 320, height: 760 });
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  await page.setViewportSize({ width: 1280, height: 900 });
  console.log("PASS device history: units, denied collection, error evidence, paging, invalid window, unknown device and outage");

  // Persisted predictions: model, horizon, explanation, evidence, unknown, stale, denied and expired.
  await openView(origin + "/console/devices/endpoint:browser-a");
  await page.getByRole("navigation", { name: "Device views" }).getByRole("link", { name: "Predictions", exact: true }).click();
  await deviceView("Predictions");
  assert.doesNotMatch(await page.locator("main").innerText(), /ct03\.v1|model:browser/);
  assert.equal((await page.locator("main").innerText()).match(/Check SMART access/g)?.length, 1);
  const records = page.locator(".prediction-list tbody tr");
  assert.equal(await records.count(), 3);
  const unknownRow = records.nth(0), waitingRow = records.nth(1), knownRow = records.nth(2);
  const sheet = page.getByRole("dialog");
  const openSheet = async row => { await row.getByRole("button", { name: "Details", exact: true }).click(); await sheet.waitFor(); return sheet; };
  const closeSheet = async () => { await page.keyboard.press("Escape"); await sheet.waitFor({ state: "hidden" }); };
  assert.equal(await unknownRow.locator(".prediction-risk").first().innerText(), "Unknown");
  assert.equal(await unknownRow.locator(".prediction-risk").first().getAttribute("data-known"), "false");
  assert.doesNotMatch(await unknownRow.innerText(), /0% failure|failure probability/);
  const unknownSheet = await openSheet(unknownRow);
  assert.match(await unknownSheet.innerText(), /ct03\.v1/);
  assert.doesNotMatch(await unknownSheet.innerText(), /0% failure|failure probability|0-day fault window/);
  assert.match(await unknownRow.innerText(), /Insufficient evidence/);
  assert.match(await unknownSheet.innerText(), /Check telemetry collection/);
  await closeSheet();
  // A healthy score waiting on fault history is a plain note, not a warning.
  assert.equal(await waitingRow.locator(".prediction-risk").first().getAttribute("data-known"), "false");
  const waitingSheet = await openSheet(waitingRow);
  assert.match(await waitingSheet.locator(".prediction-waiting").innerText(), /low risk so far[\s\S]*9 more sampled days[\s\S]*No action needed/);
  assert.equal(await waitingSheet.locator(".state-warning").filter({ hasText: "low risk" }).count(), 0);
  await closeSheet();
  assert.match(await knownRow.locator(".prediction-risk").first().innerText(), /^12\.5% failure probability$/);
  assert.match(await knownRow.innerText(), /72 hours/);
  const knownSheet = await openSheet(knownRow);
  assert.match(await knownSheet.innerText(), /ct03\.v1/);
  assert.match(await knownSheet.innerText(), /72 hours[\s\S]*model:browser[\s\S]*12 features from 60 samples[\s\S]*Sequence 9/);
  assert.match(await page.locator(".prediction-current").innerText(), /Degraded[\s\S]*12\.5% failure probability/);
  assert.equal(await page.locator(".prediction-current").getByText("Stale prediction").count(), 0);
  // This fixture's storage keeps no fault history: the card says so instead
  // of claiming the device sent no error records.
  assert.match(await page.locator(".prediction-current").innerText(), /Fault recurrence\nNot tracked\nFault history reader unavailable\. Check controller storage settings\./);
  await knownSheet.getByRole("link", { name: /Open the evidence sample/ }).click();
  await deviceView("History");
  await openView(origin + "/console/devices/endpoint:browser-b/predictions");
  const current = page.locator(".prediction-current");
  assert.match(await current.innerText(), /Stale evidence/);
  assert.equal(await current.locator(".prediction-risk").count(), 0);
  assert.match(await current.innerText(), /Check the agent for fresh telemetry/);
  let expiredReference = false;
  for (let index = 0, total = await page.locator(".prediction-list tbody tr").count(); index < total; index++) {
    const details = await openSheet(page.locator(".prediction-list tbody tr").nth(index));
    expiredReference ||= /Expired reference/.test(await details.innerText());
    await closeSheet();
  }
  assert.ok(expiredReference, "an expired assessment must say its reference expired");
  await control("model_unavailable");
  await openView(origin + "/console/devices/endpoint:browser-b/predictions");
  assert.match(await current.innerText(), /Model unavailable[\s\S]*hardware wear checks still run[\s\S]*promote an approved model through the model registry API/);
  assert.doesNotMatch(await current.innerText(), /Check the agent for fresh telemetry|failure probability/);
  await control("baseline-wear");
  await openView(origin + "/console/devices/endpoint:browser-a/predictions");
  assert.match(await current.locator(".prediction-waiting").innerText(), /No action needed/);
  assert.match(await current.innerText(), /Hardware wear\s+Critical/);
  assert.equal(await current.locator(".prediction-risk").count(), 0);
  await control("predictions-restore");
  await openView(origin + "/console/devices/endpoint:browser-fixture/predictions");
  assert.match(await page.locator(".prediction-current").innerText(), /No assessment has been recorded/);
  assert.match(await current.innerText(), /Fixture data included/);
  assert.match(await current.innerText(), /No graded storage readings\. Check SMART access/);
  assert.match(await page.locator(".condition").innerText(), /Component condition[\s\S]*carries no battery or storage condition/);
  const cpuChart = page.getByLabel("Processor load, average and peak");
  assert.equal(await cpuChart.count(), 0);
  assert.match(await page.locator(".condition").innerText(), /CPU load averaged and peaked at 0%/);
  const predictionPath = "**/api/views/devices/*/predictions*";
  for (const known of [false, true]) {
    await page.route(predictionPath, async route => {
      const response = await route.fetch();
      const json = await response.json();
      const condition = json.Predictions.Condition;
      for (const window of [condition.CPUShort, condition.CPULong]) {
        Object.assign(window, { Known: known, Average: known ? "12%" : "Unknown", Peak: known ? "21%" : "Unknown", Samples: known ? 3 : 0 });
      }
      await route.fulfill({ response, json });
    });
    await page.reload();
    await ready();
    assert.equal(await cpuChart.count(), known ? 1 : 0);
    if (!known) assert.match(await page.locator(".condition").innerText(), /No CPU load samples/);
    await page.unroute(predictionPath);
  }
  await control("predictions-denied");
  await checkView(origin + "/console/devices/endpoint:browser-a/predictions", 502);
  assert.match(await page.locator('[role="alert"]:not(#__next-route-announcer__)').innerText(), /Evidence denied/);
  assert.doesNotMatch(await page.locator("main").innerText(), /failure probability|model:browser/);
  await control("predictions-restore");
  await control("devices-outage");
  await checkView(origin + "/console/devices/endpoint:browser-a/predictions", 503);
  assert.doesNotMatch(await page.locator("main").innerText(), /failure probability/);
  await control("devices-restore");
  await checkView(origin + "/console/devices/no-such-device/predictions", 404);
  await openView(origin + "/console/devices/endpoint:browser-a/predictions");
  await page.setViewportSize({ width: 320, height: 760 });
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  await page.screenshot({ path: resolve(artifacts, "predictions-mobile.png"), fullPage: true });
  await page.setViewportSize({ width: 1280, height: 900 });
  console.log("PASS device predictions: model, horizon, explanation, evidence, unknown, stale, expired, denied, outage and unknown device");

  // Federated rounds: participants, dropout, failed aggregation, rejected candidate, denied evidence.
  await openView(origin + "/console/devices");
  await page.getByRole("navigation", { name: "Main navigation", exact: true }).getByRole("link", { name: "Insights", exact: true }).click();
  await page.getByRole("navigation", { name: "Section views", exact: true }).getByRole("link", { name: "Model rounds", exact: true }).click();
  await heading("Federated rounds");
  assert.equal(await page.locator(".federated-rounds tbody tr").count(), 3);
  await page.getByRole("link", { name: "round:browser:rejected", exact: true }).click();
  await heading("round:browser:rejected");
  assert.equal(await page.locator(".federated-outcome-state").getAttribute("data-state"), "rejected");
  const states = Object.fromEntries(await page.locator("[data-device]").evaluateAll(rows => rows.map(row => [row.dataset.device, row.dataset.state])));
  assert.deepEqual(states, { "endpoint:browser-a": "aggregated", "endpoint:browser-b": "aggregated", "endpoint:browser-c": "dropped", "endpoint:browser-d": "ineligible" });
  assert.match(await page.locator("main").innerText(), /Aggregation success is not a promotion[\s\S]*Held-out evaluation failed[\s\S]*Candidate rejected[\s\S]*roc_auc/);
  assert.equal(await page.getByRole("link", { name: "Download candidate artifact" }).count(), 0);
  assert.match(await page.locator(".federated-artifact").innerText(), /Artifact access denied/);
  await page.setViewportSize({ width: 320, height: 760 });
  await fits();
  await page.screenshot({ path: resolve(artifacts, "federated-round-mobile.png"), fullPage: true });
  await page.setViewportSize({ width: 1280, height: 900 });
  await openView(origin + "/console/federated/round:browser:short");
  assert.equal(await page.locator(".federated-outcome-state").getAttribute("data-state"), "failed");
  assert.match(await page.locator("main").innerText(), /minimum of 2 participants/);
  assert.equal(await page.locator(".federated-metrics").count(), 0);
  await checkView(origin + "/console/federated/round:browser:denied", 502);
  assert.match(await page.locator('[role="alert"]:not(#__next-route-announcer__)').innerText(), /Evidence denied/);
  assert.doesNotMatch(await page.locator("main").innerText(), /roc_auc|endpoint:browser-a/);
  await checkView(origin + "/console/federated/round:browser:missing", 404);
  await checkView(origin + "/console/federated?after=round:9", 400);
  console.log("PASS federated rounds: participants, dropout, failed aggregation, failed evaluation, rejected promotion, denied evidence and viewer artifact denial");

  // Diagnostics: a viewer follows status but is offered no action and is refused one.
  await openView(origin + "/console/devices/endpoint:browser-a");
  await page.getByRole("navigation", { name: "Device views" }).getByRole("link", { name: "Diagnostics", exact: true }).click();
  await deviceView("Diagnostics");
  assert.match(await page.locator("main").innerText(), /No diagnostics for this device/);
  assert.equal(await page.getByRole("button", { name: "Request diagnostic" }).count(), 0);
  assert.equal(await page.locator('main input[name="_csrf"]').count(), 0);
  const viewerSession = await (await context.request.get(origin + "/auth/session")).json();
  const viewerPost = await context.request.post(origin + "/console/devices/endpoint:browser-a/diagnostics", {
    headers: { Origin: origin, "X-CSRF-Token": viewerSession.csrf_token, Accept: "text/html" },
    form: { assignment_id: "console:viewer", probe_id: "storage_health.v1", component_id: "storage:disk-0" }, maxRedirects: 0 });
  assert.equal(viewerPost.status(), 403);
  await checkView(origin + "/console/devices/no-such-device/diagnostics", 404);
  console.log("PASS viewer reads diagnostics without request or cancel actions; a viewer request is denied");

  // Viewer cannot inspect audit manifests or edit lifecycle inputs.
  for (const deniedPath of ["/console/devices/endpoint:browser-a/lifecycle", "/console/audit-manifests", "/console/audit-manifests/man:browser:1"]) {
    await checkView(origin + deniedPath, 403);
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
  const hasChrome = await page.locator("[data-console-chrome=ready]").count() > 0;
  // Each group's page, and its section tabs, must fit a 320px screen.
  for (const [name, title] of hasChrome ? [["Devices", "Devices"], ["Insights", "Hardware insights"]] : [["Workspace", "Workspace"], ["Devices", "Devices"]]) {
    if (hasChrome) await page.getByRole("button", { name: "Toggle navigation" }).click();
    const link = page.getByRole("navigation", { name: "Main navigation", exact: true }).getByRole("link", { name, exact: true });
    assert.ok(await link.isVisible());
    await link.click();
    await heading(title);
    const fits = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
    assert.equal(fits, true, `horizontal overflow on ${name}`);
    assert.ok(await page.getByRole("button", { name: hasChrome ? "Toggle navigation" : "Sign out", exact: true }).isVisible());
  }
  await page.screenshot({ path: resolve(artifacts, "insights-narrow.png"), fullPage: true });
  await openView(origin + "/console/devices");
  await page.keyboard.press("Tab");
  assert.equal(await page.evaluate(() => document.activeElement.textContent), "Skip to content");
  assert.equal(await page.evaluate(() => getComputedStyle(document.activeElement).outlineStyle), "solid");
  await page.keyboard.press("Enter");
  assert.equal(await page.evaluate(() => document.activeElement.id), "main");
  console.log("PASS 320px navigation, overflow, keyboard skip link and visible focus");

  await checkView(origin + "/console/access", 403);
  await page.locator('[role="alert"]:not(#__next-route-announcer__)').getByText("Access denied", { exact: true }).waitFor();
  assert.equal(await page.getByRole("table", { name: "Console role bindings" }).count(), 0);
  console.log("PASS direct viewer access to administrator page is denied without bindings");

  await control("expire");
  await control("unknown");
  await page.goto(origin + "/console/devices/fixture-laptop");
  await heading("Sign in to Device Audit");
  await signIn();
  await heading("Sign-in denied");
  await noProtectedContent();
  console.log("PASS server-expired session requires new OIDC authentication and denies unknown account");

  await control("admin");
  await page.goto(origin + "/auth/login?return_to=/console/access");
  await heading("Console access");
  assert.match(await page.locator(".binding-list").innerText(), /viewer:browser/);
  if (hasChrome) await page.getByRole("button", { name: "Toggle navigation" }).click();
  assert.equal(await page.locator('nav[aria-label="Main navigation"] a[aria-current="page"]').first().textContent(), "Admin");
  if (hasChrome) await page.keyboard.press("Escape");
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  await openView(origin + "/console/federated/round:browser:rejected");
  assert.equal(await page.getByRole("link", { name: "Download candidate artifact" }).getAttribute("href"), "/console/api/models/candidate:round:browser:rejected/artifact");
  console.log("PASS administrator navigation and protected role listing");
  await page.goto(origin + "/console/devices/endpoint:browser-a");
  await ready();
  // Device overview consolidates pricing into one block: no duplicate standalone link or per-component price noise.
  assert.equal(await page.locator('[data-device-pricing="true"]').count(), 1, "device overview must show one pricing block");
  assert.equal(await page.getByRole("link", { name: "View replacement part prices for this device", exact: true }).count(), 0);
  assert.equal(await page.locator(".component-list").getByText(/No model recorded, so no price|No manufacturer recorded, so no price|Look up a replacement price/i).count(), 0);
  assert.equal(await page.locator('[data-device-pricing="true"]').getByRole("link", { name: "View part prices", exact: true }).getAttribute("href"), "/console/part-prices?device_id=endpoint%3Abrowser-a");
  const missingEstimates = [];
  async function checkEstimate(view) {
    await page.getByText(/Replacement parts.*3,100.*3,300.*ebay.*checked/i).first().waitFor({ timeout: 5000 }).catch(() => missingEstimates.push(view));
  }
  await checkEstimate("device");
  await page.locator(".component-list").getByText("ABC-123", { exact: true }).waitFor();
  const componentPriceLink = page.locator(".component-list").getByRole("link", { name: "Find price", exact: true });
  assert.equal(await componentPriceLink.getAttribute("href"), "/console/part-prices?maker=Dell&model=ABC-123&device_id=endpoint%3Abrowser-a");
  const devicePriceReq = page.waitForRequest(req => req.url() === origin + "/console/api/part-prices/fleet" && req.method() === "POST");
  await page.locator('[data-device-pricing="true"]').getByRole("button", { name: "Price 1 unpriced part", exact: true }).click();
  const devicePricePayload = (await devicePriceReq).postDataJSON();
  assert.deepEqual(devicePricePayload, { market: "IN", device_id: "endpoint:browser-a", public_parts_confirmed: true });
  await page.locator('[data-device-pricing="true"]').getByText("Priced 1 part.", { exact: true }).waitFor();
  await componentPriceLink.click();
  await page.waitForURL(/\/console\/part-prices\?maker=Dell&model=ABC-123&device_id=endpoint%3Abrowser-a/);
  await page.getByText("Parts in endpoint:browser-a", { exact: true }).waitFor();
  assert.equal(await page.getByLabel("Manufacturer", { exact: true }).inputValue(), "Dell");
  assert.equal(await page.getByLabel("Public part number", { exact: true }).inputValue(), "ABC-123");
  assert.equal((await page.goto(origin + "/console/part-prices")).status(), 200);
  const pricingURL = origin + "/console/api/part-prices";
  const missingPricingStates = [];
  for (const [status, message] of [
    [{ enabled: false }, "sh infra/deploy/setup.sh --part-prices"],
    [{ enabled: true, reason: "quota" }, "Provider quota exceeded"],
    [{ enabled: true, last_success: "2026-12-01T10:00:00Z" }, "Last successful price lookup"],
    [{ enabled: true }, "Price provider configured"],
  ]) {
    await page.route(pricingURL, route => route.fulfill({ json: status }));
    await page.reload();
    await page.getByText(message, { exact: false }).waitFor({ timeout: 5000 }).catch(() => missingPricingStates.push(message));
    if (!status.enabled) assert.equal(await page.getByText(/Price provider configured|Last successful price lookup/).count(), 0);
    await page.unroute(pricingURL);
  }
  // When the default IN market is unsupported, the form defaults to a supported market and warns before submit if switched back.
  await page.route(pricingURL, route => route.fulfill({ json: { enabled: true, supported_markets: ["US", "GB", "DE"] } }));
  await page.reload();
  await page.getByLabel("Market", { exact: true }).waitFor();
  assert.equal(await page.getByLabel("Market", { exact: true }).inputValue(), "US");
  await page.getByLabel("Market", { exact: true }).selectOption("IN");
  await page.getByText(/United States \(US\), United Kingdom \(GB\), Germany \(DE\)/).waitFor();
  await page.getByRole("checkbox", { name: /This is a public part number/ }).check();
  assert.equal(await page.getByRole("button", { name: "Find prices", exact: true }).isDisabled(), true);
  await page.unroute(pricingURL);

  // Admin bad_key lookup failure renders one actionable sentence without stacking a duplicate readiness banner.
  let badKeyCalled = false;
  await page.route(pricingURL, route => {
    if (route.request().method() === "POST") {
      badKeyCalled = true;
      return route.fulfill({ status: 502, json: { reason: "bad_key" } });
    }
    return route.fulfill({ json: badKeyCalled ? { enabled: true, reason: "bad_key" } : { enabled: true } });
  });
  await page.reload();
  await page.getByLabel("Manufacturer", { exact: true }).fill("Dell");
  await page.getByLabel("Public part number", { exact: true }).fill("ABC-123");
  await page.getByRole("checkbox", { name: /This is a public part number/ }).check();
  await page.getByRole("button", { name: "Find prices", exact: true }).click();
  await page.getByRole("alert").getByText(/sh infra\/deploy\/setup\.sh --part-prices/).waitFor();
  assert.equal(await page.getByText(/Provider rejected the key\./).count(), 1, "bad_key error must not stack duplicate banners");
  await page.unroute(pricingURL);
  await page.reload();
  const priceFleet = page.getByRole("button", { name: "Price 1 part", exact: true });
  assert.equal(await priceFleet.isDisabled(), true);
  await page.getByRole("checkbox", { name: /Send these parts’ manufacturer and part number/ }).check();
  await priceFleet.click();
  await page.getByText("Priced 1 part.", { exact: true }).waitFor();
  await page.getByText(/Last successful price lookup/).waitFor({ timeout: 5000 }).catch(() => missingPricingStates.push("status after batch"));
  assert.deepEqual(missingPricingStates, []);
  await page.getByLabel("Manufacturer", { exact: true }).fill("Dell");
  await page.getByLabel("Public part number", { exact: true }).fill("ABC-123");
  await page.getByRole("checkbox", { name: /This is a public part number/ }).check();
  await page.getByRole("button", { name: "Find prices", exact: true }).click();
  await page.getByText("From one offer, not a market estimate", { exact: false }).waitFor();
  await page.getByText(/Excludes labor, shipping, tax/).waitFor();
  await page.getByText("Retailer pages via Firecrawl and eBay", { exact: false }).waitFor();
  await page.getByText(/^Listed price .*1,499\.50 · from 1 new listing$/).waitFor();
  const transfer = page.getByRole("button", { name: "Send to budget review", exact: true });
  const arrived = page.waitForURL(origin + "/console/replacement-budget");
  await transfer.click();
  await arrived;
  const draft = await page.evaluate(() => JSON.parse(sessionStorage.getItem("device-audit:part-listing:v1")));
  assert.equal(draft.version, 1);
  assert.equal(draft.part_number, "ABC-123");
  assert.equal(draft.source_url, "https://seller.example/offer");
  assert.equal(draft.listed_minor, 149950);
  assert.deepEqual(Object.keys(draft).sort(), ["checked_at", "currency", "listed_minor", "manufacturer", "part_number", "source_url", "version"]);
  await page.getByRole("button", { name: "Import pricing listing", exact: true }).click();
  assert.equal(await page.getByLabel("Manufacturer part number", { exact: true }).inputValue(), "ABC-123");
  assert.equal(await page.getByLabel("Quote source link", { exact: true }).inputValue(), "https://seller.example/offer");
  assert.equal(await page.getByLabel("Total installed price for this line", { exact: true }).inputValue(), "");
  assert.equal(await page.getByRole("checkbox", { name: /I checked that this part fits/ }).isChecked(), false);
  assert.equal(await page.evaluate(() => sessionStorage.getItem("device-audit:part-listing:v1")), null);
  await page.getByLabel("Search Devices (optional)").fill("elitebook");
  await page.getByRole("checkbox", { name: "endpoint:browser-a · HP EliteBook 840 G8", exact: true }).check();
  await page.getByRole("radio", { name: /endpoint:browser-a/ }).check();
  await page.getByLabel("Component", { exact: true }).selectOption("storage:disk-0");
  await page.screenshot({ path: resolve(artifacts, "budget-picker.png"), fullPage: true });
  await page.getByLabel("Total installed price for this line", { exact: true }).fill("35");
  const date = new Date().toISOString().slice(0, 10);
  await page.getByLabel("Quote date", { exact: true }).fill(date);
  await page.getByLabel("Valid through", { exact: true }).fill(date);
  await page.getByRole("checkbox", { name: /I checked that this part fits/ }).check();
  await page.getByLabel("Disposal per replaced system (optional)", { exact: true }).fill("12");
  await page.getByLabel("Resale per replaced system (optional)", { exact: true }).fill("5");
  const compare = page.getByRole("button", { name: "Compare scenarios", exact: true });
  await compare.click();
  await page.getByText(/devices unresolved/).waitFor();
  await checkEstimate("budget");
  assert.deepEqual(missingEstimates, []);
  assert.equal(await page.getByRole("link", { name: "Quote source" }).getAttribute("href"), "https://seller.example/offer");
  await page.getByRole("checkbox", { name: /cover the entire recommended job/ }).check();
  await compare.click();
  await page.getByText(/Gross cost avoided by following recommendations: .*465/).waitFor();
  assert.equal(await page.getByText(/devices unresolved/).count(), 0);
  const csvReady = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export CSV", exact: true }).click();
  const csv = await readFile(await (await csvReady).path(), "utf8");
  assert.match(csv, /"Disposal per replaced system \(minor units\)",1200/);
  assert.match(csv, /"Resale per replaced system \(minor units\)",500/);
  assert.match(csv, /"Planned cycle date","\d{4}-\d{2}-\d{2}"/);
  assert.match(csv, /"Repair",1,100/);
  assert.match(csv, /"Device name","Device ID","Recommendation","Why","Component category","Components","Planned outlay low","Planned outlay high"/);
  assert.match(csv, /"","endpoint:browser-a","Repair","Elevated failure risk; Repair costs less than replacement","storage","storage:disk-0",3500,3500/);
  await page.getByRole("heading", { name: "Assumptions", exact: true }).waitFor();
  await page.getByText("Why: Elevated failure risk; Repair costs less than replacement", { exact: true }).waitFor();
  await page.getByText("Components: storage:disk-0", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await page.getByRole("button", { name: "Export CSV", exact: true }).waitFor({ state: "hidden" });
  assert.equal(await page.getByLabel("Total installed price for this line", { exact: true }).inputValue(), "35");
  console.log("PASS budget quotes, savings, export assumptions, and refresh without losing inputs");
  const inventoryURL = origin + "/console/api/views/devices";
  const surveyURL = origin + "/console/peripheral-surveys";
  await page.goto(surveyURL);
  const eligible = page.getByRole("checkbox", { name: /endpoint:browser-a/ });
  await eligible.check();
  await page.getByRole("checkbox", { name: /endpoint:browser-b/ }).check();
  await page.screenshot({ path: resolve(artifacts, "survey-picker.png"), fullPage: true });
  await page.getByText("Review selection or paste IDs in bulk").click();
  assert.equal(await page.getByLabel("Bulk device IDs").inputValue(), "endpoint:browser-a\nendpoint:browser-b");
  const surveyAPI = origin + "/console/api/peripheral-surveys";
  await page.route(surveyAPI, route => route.fulfill({ status: 201, json: { cycles: [{}] } }), { times: 1 });
  const refreshedDevices = page.waitForResponse(response => response.url() === inventoryURL);
  const submitted = page.waitForRequest(req => req.method() === "POST" && req.url() === surveyAPI);
  await page.getByRole("button", { name: "Open survey", exact: true }).click();
  assert.deepEqual((await submitted).postDataJSON().devices, ["endpoint:browser-a", "endpoint:browser-b"]);
  await page.getByText(/^Survey opened/).waitFor();
  await refreshedDevices;

  // Administrators move devices into a lab from the Devices page.
  await page.goto(origin + "/console/devices");
  await ready();
  await page.getByRole("button", { name: "Move devices to a group", exact: true }).click();
  const groupSheet = page.getByRole("dialog", { name: "Move devices to a group" });
  await groupSheet.getByRole("checkbox", { name: /endpoint:browser-a/ }).check();
  await groupSheet.getByLabel("Group", { exact: true }).fill("crie.lab-1");
  const groupAPI = origin + "/console/api/device-groups";
  await page.route(groupAPI, route => route.fulfill({ json: { schema_version: "device-audit.device-group-assignment.v1", group_id: "crie.lab-1", changed: 1, unchanged: 0 } }), { times: 1 });
  const moved = page.waitForRequest(req => req.method() === "POST" && req.url() === groupAPI);
  await groupSheet.getByRole("button", { name: "Move devices", exact: true }).click();
  const moveRequest = await moved;
  assert.deepEqual(moveRequest.postDataJSON(), { schema_version: "device-audit.device-group-assignment.v1", group_id: "crie.lab-1", device_ids: ["endpoint:browser-a"] });
  assert.ok(moveRequest.headers()["x-csrf-token"], "group move must send the CSRF token");
  await groupSheet.getByText("Moved 1 device to crie.lab-1.", { exact: true }).waitFor();
  await page.route(groupAPI, route => route.fulfill({ status: 409, json: {} }), { times: 1 });
  await groupSheet.getByRole("button", { name: "Move devices", exact: true }).click();
  await groupSheet.getByText("One of these devices is revoked. Remove it and retry.", { exact: true }).waitFor();
  await page.keyboard.press("Escape");
  console.log("PASS administrators move devices into a group");

  // The fixture fleet reports no condition blocks, so the real route marks
  // every device as needing condition data; a mocked plan checks a worn part.
  await page.goto(origin + "/console/recommendations");
  await page.getByText(/^3 devices · 3 needs condition data · trends projected to /).waitFor();
  await page.getByText("This controller has no daily wear history, so wear trends aren’t projected.", { exact: true }).waitFor();
  assert.equal(await page.getByRole("link", { name: "Recommendations", exact: true }).count() > 0, true);
  const planURL = origin + "/console/api/condition-plan?currency=INR&group_id=crie.lab-1";
  let planQuery = "";
  await page.route(url => url.pathname === "/console/api/condition-plan", route => {
    planQuery = new URL(route.request().url()).search;
    return route.fulfill({ json: {
      schema_version: "device-audit.condition-plan.v1", policy_version: "condition-policy.v1", generated_at: new Date().toISOString(),
      horizon: "2028-03-31", wear_history: true, partial: false, inventory_unreadable: 1, group_id: "crie.lab-1", groups: ["crie.lab-1"], manufacturers: ["Dell Inc."], devices: [{
        device_id: "endpoint:browser-a", device_name: "lab-a-001", group_id: "crie.lab-1", manufacturer: "Dell Inc.", model: "OptiPlex 7010",
        age_months: 77, age_source: "acquisition_year", observed_at: new Date().toISOString(),
        action: "replace", priority: "urgent", score: 72, reasons: ["part_critical", "age_limit_reached"],
        parts: [{ component_id: "storage:disk-0", kind: "storage", action: "replace", status: "critical", signal: "percentage_used",
          label: "Rated endurance used", value: 100, unit: "percent", rule: "Critical at 100%." }],
        projections: [{ gauge: "battery_health", component_id: "battery:0", unit: "percent", threshold: 60, readings: 60, span_days: 59,
          latest: 74.15, per_month: -3.04, at_horizon: 27, crosses_on: "2027-05-07" }],
        cost: { low_minor: 5000000, high_minor: 5000000, complete: true, lines: [
          { kind: "device", source: "saved_replacement_cost", low_minor: 5000000, high_minor: 5000000 }] },
      }, {
        device_id: "endpoint:browser-b", group_id: "crie.lab-1", manufacturer: "Dell Inc.", model: "OptiPlex 7010",
        age_months: 30, age_source: "acquisition_year", observed_at: new Date().toISOString(),
        action: "upgrade", priority: "planned", score: 25, reasons: ["wear_projected"],
        parts: [{ component_id: "battery:0", kind: "battery", action: "replace", status: "projected", signal: "battery_health",
          label: "Battery health", value: 70, unit: "percent", rule: "Trend crosses 60% before the horizon." }],
        projections: [],
        cost: { low_minor: 0, high_minor: 0, complete: false, lines: [
          { component_id: "battery:0", kind: "battery", part_number: "DELL-7FMXV", low_minor: null, high_minor: null, unpriced: "no_part_price" }] },
      }],
      budget: { currency: "INR", part_prices: true, unassessed: 1, oldest_price_check: null,
        total: { key: "all", devices: 2, low_minor: 5000000, high_minor: 5000000, unpriced_lines: 1 },
        by_priority: [{ key: "urgent", devices: 1, low_minor: 5000000, high_minor: 5000000, unpriced_lines: 0 },
          { key: "planned", devices: 1, low_minor: 0, high_minor: 0, unpriced_lines: 1 }],
        by_group: [{ key: "crie.lab-1", devices: 2, low_minor: 5000000, high_minor: 5000000, unpriced_lines: 1 }],
        by_manufacturer: [{ key: "Dell Inc.", devices: 2, low_minor: 5000000, high_minor: 5000000, unpriced_lines: 1 }],
        by_kind: [{ key: "device", devices: 1, low_minor: 5000000, high_minor: 5000000, unpriced_lines: 0 },
          { key: "battery", devices: 1, low_minor: 0, high_minor: 0, unpriced_lines: 1 }] },
    } });
  });
  await page.reload();
  // The mocked plan is the same for every query, so wait for the lab's request.
  await Promise.all([
    page.waitForResponse(response => response.url() === planURL),
    page.getByLabel("Lab or group", { exact: true }).selectOption("crie.lab-1"),
  ]);
  await page.getByText("Replace storage:disk-0: Rated endurance used 100%", { exact: true }).waitFor();
  assert.equal(origin + "/console/api/condition-plan" + planQuery, planURL);
  const recList = page.getByRole("list", { name: "Device recommendations" });
  await recList.getByRole("link", { name: "lab-a-001", exact: true }).waitFor();
  assert.match(await recList.innerText(), /lab-a-001[\s\S]*endpoint:browser-a/);
  await recList.getByRole("link", { name: "endpoint:browser-b", exact: true }).waitFor();
  // A device whose inventory is unreadable has no known lab, so the lab's plan says it may be missing.
  await page.getByText("1 device’s stored inventory couldn’t be read, so its lab and vendor are unknown. This filtered plan and its budget may leave it out.", { exact: true }).waitFor();
  await page.getByText(/^Battery health \(battery:0\): 74\.2% now, −3 points a month over 59 days → 27% by .*2028; reaches the critical 60% on .*2027$/).waitFor();
  const years = await page.getByLabel("Plan through", { exact: true }).locator("option").evaluateAll(options => options.map(o => o.value));
  assert.equal(years.length, 3);
  await Promise.all([
    page.waitForRequest(request => new URL(request.url()).search === "?currency=INR&group_id=crie.lab-1&horizon=" + years[2]),
    page.getByLabel("Plan through", { exact: true }).selectOption(years[2]),
  ]);
  await page.getByText("Urgent · Replace device", { exact: true }).waitFor();
  await page.getByText("Dell Inc. OptiPlex 7010", { exact: false }).first().waitFor();
  // The budget states its known subtotal, unpriced work and unbudgeted devices.
  await page.getByText(/^Known subtotal ₹50,000 for 2 devices, plus 1 unpriced item\. .* 1 device has no condition data and isn’t budgeted\.$/).waitFor();
  const budget = page.getByLabel("Plan budget", { exact: true });
  await budget.getByRole("row", { name: /^Whole devices 1 device ₹50,000$/ }).waitFor();
  await budget.getByRole("row", { name: /^Batteries 1 device ₹0\s*\+ 1 unpriced$/ }).waitFor();
  await page.getByText("Whole device: ₹50,000, saved replacement cost", { exact: true }).waitFor();
  await page.getByText("Batteries battery:0 (DELL-7FMXV): not priced, no stored price: look it up in Part prices", { exact: true }).waitFor();
  await Promise.all([
    page.waitForRequest(request => new URL(request.url()).searchParams.get("currency") === "USD"),
    page.getByLabel("Currency", { exact: true }).selectOption("USD"),
  ]);
  await page.unroute(url => url.pathname === "/console/api/condition-plan");
  console.log("PASS recommendations rank worn devices, filter by lab and total the plan budget");
  await page.goto(surveyURL);

  const rows = Array.from({ length: 20 }, (_, i) => ({ ID: "endpoint:test-" + i }));
  await page.route(inventoryURL, route => route.fulfill({ json: { Inventory: {
    State: "ready", Rows: rows, NextURL: "/console/devices?after=last",
  } } }), { times: 1 });
  await page.route(inventoryURL + "?after=last", route => route.fulfill({ json: { Inventory: {
    State: "ready", Rows: [{ ID: "endpoint:last", HardwareModel: "ThinkPad" }, { ID: "retired", RevokedAt: "yesterday" }],
  } } }), { times: 1 });
  await page.reload();
  await page.getByText("Showing 20 of 21. Narrow your search.").waitFor();
  assert.equal(await page.getByRole("checkbox").count(), 20);
  await page.getByLabel("Search Eligible devices").fill("thinkpad");
  await page.getByRole("checkbox", { name: /endpoint:last/ }).check();
  await page.route(inventoryURL, route => route.fulfill({ json: { Inventory: { State: "empty", Rows: null } } }));
  await page.reload();
  await page.getByText(/No enrolled devices yet/).waitFor();
  assert.equal(await page.getByRole("link", { name: "Open Onboarding", exact: true }).getAttribute("href"), "/console/onboarding");
  await page.unroute(inventoryURL);
  let releaseInventory;
  const holdInventory = new Promise(resolve => { releaseInventory = resolve; });
  await page.route(inventoryURL, async route => {
    await holdInventory;
    await route.fulfill({ status: 503 });
  }, { times: 1 });
  await page.reload();
  await page.getByText("Loading devices…", { exact: true }).waitFor();
  releaseInventory();
  await page.getByText(/Couldn’t load devices/).waitFor();
  await page.getByRole("button", { name: "Retry loading devices" }).click();
  await eligible.waitFor();
  // A fleet larger than the picker lists, whose first 1,000 devices are all
  // revoked: the walk stops at 20 pages and an exact typed ID stays selectable.
  let inventoryPages = 0;
  const inventoryPath = url => url.pathname === "/console/api/views/devices";
  await page.route(inventoryPath, route => {
    const n = Number(new URL(route.request().url()).searchParams.get("after") ?? 0);
    inventoryPages++;
    return route.fulfill({ json: { Inventory: {
      State: "ready", Rows: [{ ID: "endpoint:page-" + n, RevokedAt: "2026-01-01T00:00:00Z" }], NextURL: "/console/devices?after=" + (n + 1),
    } } });
  });
  await page.reload();
  await page.getByText("Listing the first 1,000 devices. Type an exact device ID to use another.", { exact: true }).waitFor();
  assert.equal(inventoryPages, 20);
  await page.getByLabel("Search Eligible devices").fill("endpoint:far-away");
  await page.getByRole("checkbox", { name: "Use device ID “endpoint:far-away”", exact: true }).check();
  await page.getByText("Review selection or paste IDs in bulk").click();
  assert.equal(await page.getByLabel("Bulk device IDs").inputValue(), "endpoint:far-away");
  // Text that cannot be a device ID is never offered as one.
  await page.getByLabel("Search Eligible devices").fill("Dell Latitude");
  await page.getByText("No matches. Try another name or model.", { exact: true }).waitFor();
  await page.unroute(inventoryPath);
  console.log("PASS survey multi-select, empty onboarding link, inventory retry and large-fleet cap");


  // Diagnostics: request an allowlisted probe, resubmit, cancel, and follow durable status.
  const diagnostics = origin + "/console/devices/endpoint:browser-a/diagnostics";
  const rowOf = id => page.locator(`tr[data-row-id="${id}"]`);
  const statusOf = async id => rowOf(id).locator("[data-state]").first().getAttribute("data-state");
  const sheetText = async id => {
    await rowOf(id).getByRole("button", { name: /^Details for / }).click();
    const dialog = page.getByRole("dialog");
    const text = await dialog.innerText();
    await page.keyboard.press("Escape");
    await dialog.waitFor({ state: "hidden" });
    return text;
  };
  const requestDiagnostic = async probe => {
    await openView(diagnostics);
    await deviceView("Diagnostics");
    const id = await page.locator('input[name="assignment_id"]').inputValue();
    assert.match(id, /^console:[0-9a-f]{24}$/);
    await page.getByRole("radio", { name: new RegExp(probe) }).check();
    await page.getByRole("button", { name: "Request diagnostic" }).click();
    await page.getByRole("status").filter({ hasText: "Diagnostic requested" }).waitFor();
    return id;
  };
  const first = await requestDiagnostic("Recent system errors");
  assert.equal(page.url(), diagnostics + "?notice=requested");
  assert.match(await page.getByRole("status").innerText(), /Diagnostic requested/);
  assert.equal(await statusOf(first), "pending");
  assert.match(await rowOf(first).innerText(), /system_errors\.v1 \(Last 3600 seconds, at most 64 events\)/);
  // Reloading after the redirect never resubmits; a replayed form queues nothing new.
  await page.reload();
  await ready();
  assert.equal(await page.locator("tr[data-row-id]").count(), 1);
  assert.equal((await page.goto(origin + "/console/assistant")).status(), 200);
  const attachSurveys = page.getByLabel("Send recent aggregate peripheral survey trends to the provider");
  assert.equal(await attachSurveys.isChecked(), false);
  await attachSurveys.check();
  assert.equal((await assistantPayload("Which peripherals are people reporting problems with?")).include_surveys, true);
  await page.getByRole("link", { name: "Peripheral survey trends", exact: true }).waitFor();
  await openView(diagnostics);
  console.log("PASS administrator explicitly attaches survey trends and receives the report link");
  const adminSession = await (await context.request.get(origin + "/auth/session")).json();
  const replay = await context.request.post(diagnostics, { headers: { Origin: origin, Accept: "text/html" }, maxRedirects: 0,
    form: { _csrf: adminSession.csrf_token, assignment_id: first, probe_id: "system_errors.v1", lookback_seconds: "3600", max_entries: "64" } });
  assert.equal(replay.status(), 303);
  assert.equal(replay.headers().location, "/console/devices/endpoint:browser-a/diagnostics?notice=already-requested");
  const shell = await context.request.post(diagnostics, { headers: { Origin: origin, Accept: "text/html" }, maxRedirects: 0,
    form: { _csrf: adminSession.csrf_token, assignment_id: "console:shell", probe_id: "powershell", command: "whoami" } });
  assert.equal(shell.status(), 400);
  await page.reload();
  await ready();
  assert.equal(await page.locator("tr[data-row-id]").count(), 1);
  await rowOf(first).getByRole("button", { name: "Cancel diagnostic" }).click();
  await page.getByRole("status").filter({ hasText: "cancelled before the device received it" }).waitFor();
  assert.equal(await statusOf(first), "cancelled");
  assert.equal(await rowOf(first).getByRole("button", { name: "Cancel diagnostic" }).count(), 0);

  const running = await requestDiagnostic("Storage health");
  await control("diagnostic-lease");
  await page.reload();
  await ready();
  assert.equal(await statusOf(running), "leased");
  await rowOf(running).getByRole("button", { name: "Cancel diagnostic" }).click();
  await rowOf(running).locator('[data-state="cancel_requested"]').waitFor();
  assert.equal(await statusOf(running), "cancel_requested");

  const failing = await requestDiagnostic("Storage health");
  await control("diagnostic-fail");
  await page.reload();
  await ready();
  assert.equal(await statusOf(failing), "failed");
  assert.match(await sheetText(failing), /A failed probe is not a device fault finding/);
  const late = await requestDiagnostic("Storage health");
  await control("diagnostic-late");
  await page.reload();
  await ready();
  assert.equal(await statusOf(late), "succeeded");
  assert.match(await rowOf(late).innerText(), /Reported after deadline/);
  assert.match(await sheetText(late), /Reported after deadline[\s\S]*ref:browser:late/);
  const finishedCancel = await context.request.post(`${diagnostics}/${failing}/cancel`, { headers: { Origin: origin, Accept: "text/html" }, maxRedirects: 0,
    form: { _csrf: adminSession.csrf_token } });
  assert.equal(finishedCancel.status(), 409);
  assert.match(await finishedCancel.text(), /already finished/);
  await page.setViewportSize({ width: 320, height: 760 });
  await page.reload();
  await ready();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, "diagnostics overflow at 320px");
  await page.screenshot({ path: resolve(artifacts, "diagnostics-mobile.png"), fullPage: true });
  await page.setViewportSize({ width: 1280, height: 900 });
  console.log("PASS admin requests, resubmits, cancels and follows diagnostics: pending, cancelled, cancel requested, failed probe and late report");

  // Admin lifecycle analysis & validated inputs + audit manifest verification workflow (#125 WEB09).
  await checkView(origin + "/console/devices/endpoint:browser-b/lifecycle", 200);
  const sparseText = await page.textContent("body");
  assert(sparseText.includes("Not assessed"));
  assert(sparseText.includes("Insufficient evidence"));
  assert(!sparseText.includes("0.0%"));
  assert(!sparseText.includes("0.00 kg CO2e"));
  assert(!sparseText.includes("0.0 months"));

  await openView(origin + "/console/devices/endpoint:browser-a");
  await page.getByRole("navigation", { name: "Device views" }).getByRole("link", { name: "Lifecycle", exact: true }).click();
  await page.waitForURL(origin + "/console/devices/endpoint:browser-a/lifecycle");

  // Invalid inputs render 400 with submitted form text preserved.
  await page.getByLabel("Currency (3 uppercase letters, e.g. USD)").fill("12");
  await page.getByLabel("Device age (months)").fill("-5");
  await page.getByLabel("Repair cost (major currency units)").fill("badcost");
  const badSavePromise = page.waitForResponse(r => r.url().endsWith("/console/devices/endpoint:browser-a/lifecycle") && r.request().method() === "POST");
  await page.getByRole("button", { name: "Save and evaluate lifecycle" }).click();
  const badSaveResp = await badSavePromise;
  assert.equal(badSaveResp.status(), 400);
  if (hasChrome) assert.equal(badSaveResp.request().isNavigationRequest(), false);
  const rejectedInputs = page.getByText("Submitted lifecycle inputs were rejected", { exact: false }).first();
  await rejectedInputs.waitFor();
  await page.waitForFunction(message => message.getBoundingClientRect().bottom <= innerHeight, await rejectedInputs.elementHandle());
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
  const lifecyclePost = page.waitForResponse(response => response.request().method() === "POST" && response.url().endsWith("/lifecycle"));
  await Promise.all([
    lifecyclePost,
    page.getByRole("button", { name: "Save and evaluate lifecycle" }).click(),
  ]);
  assert.equal((await lifecyclePost).status(), 200, await page.locator("main").innerText());
  await page.waitForURL(origin + "/console/devices/endpoint:browser-a/lifecycle?saved=1");
  await page.reload();
  await ready();
  assert.equal(await page.getByLabel("Currency (3 uppercase letters, e.g. USD)").inputValue(), "USD");
  assert.equal(await page.getByLabel("Device age (months)").inputValue(), "24");
  assert.equal(await page.getByLabel("Repair cost (major currency units)").inputValue(), "120");
  assert.equal(await page.getByLabel("Replacement cost (major currency units)").inputValue(), "900");
  assert.equal(await page.getByLabel("Device class").inputValue(), "laptop");

  const lifecycleText = await page.locator("main").innerText();
  assert.doesNotMatch(lifecycleText, /integrity_only|not_established|Model provenance|\.v1|[a-f0-9]{16}/);
  assert.match(lifecycleText, /Integrity only[\s\S]*Not established/);
  await page.screenshot({ path: resolve(artifacts, "lifecycle-closed.png"), fullPage: true });
  await page.getByText("Evaluated inputs and provenance", { exact: true }).click();
  const fullText = await page.textContent("body");
  assert(fullText.includes("lifecycle-policy.v1"));
  assert.match(fullText, /Model provenance[\s\S]*1\.0\.0/);
  assert(fullText.includes("device-sustainability.v1"));
  assert(fullText.includes("82.3%"));
  assert(fullText.includes("conservative range"));
  assert(fullText.includes("device-longevity.v1"));
  assert(fullText.includes("80% nominal coverage"));
  assert(fullText.includes("ev:browser:tel"));
  assert(fullText.includes("man:browser:1"));
  assert(fullText.includes("Integrity only"));
  assert(fullText.includes("Not established"));
  await page.screenshot({ path: resolve(artifacts, "lifecycle-desktop.png"), fullPage: true });

  await page.setViewportSize({ width: 320, height: 760 });
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), "lifecycle 320px overflow");
  await page.screenshot({ path: resolve(artifacts, "lifecycle-mobile.png"), fullPage: true });
  await page.setViewportSize({ width: 1280, height: 900 });

  // Audit manifest index & detail pages, including live tampered digest_mismatch state.
  await openView(origin + "/console/audit-manifests");
  assert.doesNotMatch(await page.locator("main").innerText(), /integrity_only|not_established|digest_mismatch|\.v1/);
  await page.screenshot({ path: resolve(artifacts, "reports-index.png"), fullPage: true });
  const manifestsText = await page.textContent("body");
  assert(manifestsText.includes("man:browser:1"));
  assert(manifestsText.includes("man:browser:tampered"));
  await page.getByRole("link", { name: "man:browser:1" }).click();
  await page.waitForURL(origin + "/console/audit-manifests/man:browser:1");
  await page.getByRole("heading", { name: "Manifest man:browser:1" }).waitFor();
  await page.screenshot({ path: resolve(artifacts, "reports.png"), fullPage: true });
  const reportText = await page.locator("main").innerText();
  assert.doesNotMatch(reportText, /integrity_only|not_established|\.v1|SHA-256/);
  assert.match(reportText, /Integrity only · Not established/);
  await page.getByRole("button", { name: "Policy and digests" }).click();
  assert.match(await page.locator("main").innerText(), /Manifest SHA-256[\s\S]*[a-f0-9]{64}/);
  for (const summary of await page.getByText("Versions and digests", { exact: true }).all()) await summary.click();
  const man1Text = await page.locator("main").innerText();
  assert(man1Text.includes("Verified"));
  assert(man1Text.includes("ev:browser:pred"));
  assert(man1Text.includes("device-audit.health-rules.v1") || man1Text.includes("health-rules.v1"));

  await openView(origin + "/console/audit-manifests/man:browser:tampered");
  const tamperText = await page.textContent("body");
  assert(tamperText.includes("Digest mismatch"));
  assert(tamperText.includes("Verification failed"));

  // #129: the detail page calls the real verification route and shows distinct
  // states. The browser test controller mounts no chain verifier, so the unmocked
  // call must report that honestly instead of inventing a verdict.
  await openView(origin + "/console/audit-manifests/man:browser:1");
  const chainResult = page.locator("[data-chain-verify-result]");
  await chainResult.locator("[data-verdict]").first().waitFor();
  assert.equal(await chainResult.locator("[data-verdict]").first().getAttribute("data-verdict"), "http-404");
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
    assert.ok(text.includes("Integrity only") && text.includes("Not established"));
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
  if (hasChrome) {
    await page.getByRole("button", { name: "Account menu", exact: true }).click();
    await page.getByRole("menuitem", { name: "Sign out", exact: true }).click();
  } else {
    await page.getByRole("button", { name: "Sign out", exact: true }).click();
  }
  assert.equal(await (await logoutRequest).headerValue("origin"), origin);
  await heading("Signed out");
  assert.equal((await context.request.get(origin + "/auth/session")).status(), 401);
  await noProtectedContent();
  await control("unknown");
  await page.goBack();
  await page.goto(origin + "/console/audit-manifests");
  await heading("Sign in to Device Audit");
  await noProtectedContent();
  console.log("PASS CSRF-protected logout revokes session; browser Back revalidates without cached content");

  await control("viewer");
  await page.goto(origin + "/auth/login");
  await heading("Needs action");
  await control("outage");
  await page.goto(origin + "/console/devices/fixture-laptop");
  assert.equal((await context.request.get(origin + "/auth/session")).status(), 503);
  await heading("Sign-in service unavailable");
  await noProtectedContent();
  await control("restore");
  console.log("PASS auth-store outage fails closed with a recoverable public error");

  await page.clock.install();
  await page.goto(origin + "/console/devices");
  await ready();
  await page.locator('[data-inventory-updated="true"]').getByText("Last updated just now").waitFor();
  await page.clock.fastForward(65 * 1000);
  await page.locator('[data-inventory-updated="true"]').getByText("Last updated 1 min ago").waitFor();
  console.log("PASS devices list last-updated clock advances in real time");
  await page.goto(origin + "/console");
  await heading("Needs action");
  await page.clock.fastForward(16 * 60 * 1000);
  await heading("Session expired");
  await noProtectedContent();
  console.log("PASS local expiry timer clears protected content and offers sign-in");

  const noJS = await browser.newContext({ ignoreHTTPSErrors: true, javaScriptEnabled: false });
  const basicPage = await noJS.newPage();
  await basicPage.goto(origin + "/auth/login?return_to=/console/devices");
  assert.match(await basicPage.getByText(/The console needs JavaScript/).innerText(), /load device data/);
  assert.doesNotMatch(await basicPage.locator("body").innerText(), /endpoint:browser|viewer:browser/);
  await noJS.close();
  console.log("PASS the Next document contains no protected data before client authentication");
  assert.deepEqual(errors, [], "browser JavaScript errors");
  console.log(`Browser: ${browser.version()}; screenshots: ${artifacts}`);
} finally {
  await browser.close();
}
