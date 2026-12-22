import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { chromium } from "playwright-core";

const origin = process.argv[2];
const dashboard = `${origin}/console/dashboard`;
const overview = `${origin}/console/api/dashboard/overview`;
const login = "/auth/login?return_to=%2Fconsole%2Fdashboard";
const artifacts = resolve("../../../artifacts/console");
await mkdir(artifacts, { recursive: true });
const browser = await chromium.launch({ executablePath: process.env.BROWSER_PATH, headless: true });
const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 960 } });
const page = await context.newPage();
page.setDefaultTimeout(10_000);
const errors = [];
page.on("pageerror", (error) => errors.push(error.message));
await page.addInitScript(() => {
  window.dashboardPolicyViolations = [];
  document.addEventListener("securitypolicyviolation", (event) => {
    window.dashboardPolicyViolations.push(`${event.violatedDirective} ${event.blockedURI}`);
  });
});

const control = async (action) => assert.equal((await context.request.post(`${origin}/__test/${action}`)).status(), 204);
const heading = (name) => page.getByRole("heading", { name, exact: true });
const signIn = () => page.locator(`a[href="${login}"]`).filter({ visible: true }).click();
const fixtureDevice = () => page.getByRole("link", { name: "endpoint:browser-fixture", exact: true });
// The offline device is the only one in the landing action queue.
const queueDevice = () => page.getByRole("link", { name: "endpoint:browser-b", exact: true });
const refreshButton = () => page.getByRole("button", { name: "Refresh", exact: true });
const refresh = () => refreshButton().click();
const search = () => page.getByRole("searchbox", { name: "Search devices" });
const rows = () => page.getByRole("table", { name: "Devices" }).getByRole("row");
const summaryCards = () => page.locator('[data-slot="section-cards"]');
const fits = async () => assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);

try {
  assert.equal((await context.request.get(overview, { headers: { Accept: "application/json" } })).status(), 401);
  const response = await page.goto(dashboard);
  assert.equal(response.status(), 200);
  assert.match(response.headers()["cache-control"], /no-store/);
  assert.match(response.headers()["content-security-policy"], /script-src 'self' 'nonce-/);
  await heading("Sign in to Device Audit").waitFor();
  assert.equal(await fixtureDevice().count(), 0);
  await page.screenshot({ path: resolve(artifacts, "dashboard-sign-in.png"), fullPage: true });

  await control("offline-b");
  await signIn();
  await queueDevice().waitFor();
  assert.equal(page.url(), dashboard);
  // Viewer header bell shows device open-alert count (excluding admin-only controller_ops),
  // and the overview "Needs attention" card shows device name with device ID as secondary text.
  const viewerBell = page.locator("main > header").getByRole("link", { name: "Alerts (2 open)", exact: true });
  await viewerBell.waitFor();
  const needsAttentionCard = page.locator('[data-dashboard-alerts="true"]');
  await needsAttentionCard.waitFor();
  await needsAttentionCard.getByRole("link", { name: "lab-b-002", exact: true }).first().waitFor();
  await needsAttentionCard.getByText("endpoint:browser-b", { exact: true }).first().waitFor();
  assert.equal(await needsAttentionCard.getByRole("button", { name: "Acknowledge", exact: true }).count(), 0);
  assert.doesNotMatch(await needsAttentionCard.innerText(), /Controller ops/);
  assert.equal(await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "Admin", exact: true }).count(), 0);
  // The landing table is the action queue: the offline device, not the two
  // healthy current ones, which stay one search or click away.
  assert.equal(await rows().count(), 2);
  assert.equal(await page.getByRole("button", { name: /Rename device|Set device name/ }).count(), 0);
  assert.match(await rows().nth(1).innerText(), /endpoint:browser-b\s+Offline/);
  assert.equal(await fixtureDevice().count(), 0);
  // Temp column is hidden when no row has a temperature reading; duplicated "All N devices" toolbar link is absent.
  assert.equal(await page.getByRole("table", { name: "Devices" }).getByRole("columnheader", { name: "Temp", exact: true }).count(), 0, "Temp column must be hidden when all temps are null");
  assert.equal(await page.getByRole("link", { name: /^All \d+ devices$/ }).count(), 0, "duplicated All N devices link must be absent");
  assert.match(await rows().nth(1).innerText(), /0%/);
  assert.match(await rows().nth(1).innerText(), /No current reading/);
  // The landing page shows only counts an admin can act on: no fleet CPU
  // average, no snapshot clock card and no charts that repeat the counts.
  assert.doesNotMatch(await summaryCards().innerText(), /Fleet CPU average|Audit snapshot/);
  assert.equal(await page.locator('[data-slot="chart"]').count(), 0);
  assert.match(await summaryCards().innerText(), /Not yet judged[\s\S]*Open a device to see why/);
  assert.equal((await context.cookies()).find((cookie) => cookie.name === "__Host-device-audit-session").httpOnly, true);
  assert.deepEqual(await page.evaluate(() => window.dashboardPolicyViolations), []);
  await page.screenshot({ path: resolve(artifacts, "dashboard-desktop.png"), fullPage: true });

  // A search reaches past the queue to healthy devices.
  await search().fill("browser");
  await fixtureDevice().waitFor();
  assert.match(await rows().filter({ has: fixtureDevice() }).innerText(), /Fixture/);
  await page.getByRole("button", { name: "Device", exact: true }).click();
  assert.match(await rows().nth(1).innerText(), /endpoint:browser-a/);
  await page.getByRole("button", { name: "Last sample", exact: true }).click();
  assert.match(await rows().nth(1).innerText(), /endpoint:browser-b/);
  await page.getByRole("button", { name: "Last sample", exact: true }).click();
  assert.match(await rows().last().innerText(), /endpoint:browser-b/);
  await page.getByRole("button", { name: "Last sample", exact: true }).click();
  assert.match(await rows().nth(1).innerText(), /endpoint:browser-b/);
  await search().fill("browser-b");
  assert.equal(await rows().count(), 2);
  assert.equal(await fixtureDevice().count(), 0);
  const refreshGate = Promise.withResolvers();
  // The queue lists fewer devices than the fleet, so search runs on the server.
  await page.route(`${overview}?search=browser-b`, async (route) => {
    await refreshGate.promise;
    await route.continue();
  }, { times: 1 });
  await refresh();
  await page.locator('main > [aria-busy="true"]').waitFor();
  assert.equal(await rows().count(), 2);
  assert.equal(await search().inputValue(), "browser-b");
  await summaryCards().waitFor();
  refreshGate.resolve();
  await page.locator('main > [aria-busy="false"]').waitFor();
  assert.equal(await search().inputValue(), "browser-b");
  await page.evaluate(() => {
    Object.defineProperty(document, "hidden", { configurable: true, value: true });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  assert.equal(await page.getByRole("table", { name: "Devices" }).count(), 0);
  await page.evaluate(() => {
    delete document.hidden;
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await search().waitFor();
  assert.equal(await search().inputValue(), "browser-b");
  await search().fill("");
  await search().blur();
  await queueDevice().waitFor();
  assert.equal(await fixtureDevice().count(), 0);

  // An empty queue claims health only when every device reported a healthy
  // verdict, keeps actionable fleet stats visible without dead or duplicate
  // tiles, and a partial scan says which devices it checked.
  await control("all-healthy");
  for (const [scenario, expected] of [
    ["model_unavailable", /No prediction model.*hardware wear checks.*approved model/is],
    ["insufficient_evidence", /2 building history/],
    ["mixed", /1 scored · 1 building history/],
  ]) {
    await control(scenario);
    await refresh();
    const predictions = summaryCards().getByRole("link", { name: /predictions/i });
    await predictions.filter({ hasText: expected }).waitFor();
    assert.doesNotMatch(await summaryCards().innerText(), /All clear/);
    assert.equal(await predictions.locator(".text-status-good").count(), 0);
  }
  await control("predictions-healthy");
  await refresh();
  await summaryCards().filter({ hasText: "2 assessed" }).waitFor();
  await page.getByText("All 3 active devices are reporting. No flags in reported readings.", { exact: true }).waitFor();
  assert.doesNotMatch(await summaryCards().innerText(), /Not yet judged|Attention needed/);
  assert.match(await summaryCards().innerText(), /Enrolled devices[\s\S]*3 \/ 3[\s\S]*All clear/);
  assert.match(await summaryCards().innerText(), /Last report[\s\S]*Checked /);
  assert.match(await summaryCards().innerText(), /Open predictions[\s\S]*0[\s\S]*2 assessed/);
  assert.equal(await page.locator('[data-dashboard-subsystems="true"]').count(), 0);
  // Every KPI tile on a healthy fleet is an interactive link or button (no dead tiles).
  assert.equal(await summaryCards().locator(":scope > div > div").count(), 0);
  assert.equal(await summaryCards().getByRole("link", { name: /Enrolled devices/ }).getAttribute("href"), "/console/devices");
  assert.equal(await summaryCards().getByRole("link", { name: /Open predictions/ }).getAttribute("href"), "/console/insights");
  await page.screenshot({ path: resolve(artifacts, "dashboard-healthy-fleet.png"), fullPage: true });
  await summaryCards().getByRole("button", { name: /Last report/ }).click();
  await fixtureDevice().waitFor();
  assert.equal(await rows().count(), 4);
  await summaryCards().getByRole("button", { name: /Last report/ }).click();
  await page.getByText("All 3 active devices are reporting. No flags in reported readings.", { exact: true }).waitFor();
  await control("predictions-restore");
  await control("unjudged");
  await refresh();
  await page.getByText("No offline or flagged devices, but 3 of 3 active devices have not reported hardware condition yet.", { exact: true }).waitFor();
  assert.equal(await page.getByRole("link", { name: /^All \d+ devices$/ }).count(), 0);
  await control("partial-on");
  await refresh();
  await page.getByText("No offline or flagged devices in the first 3 enrolled devices, but 3 of 3 active devices checked have not reported hardware condition yet.", { exact: true }).waitFor();
  await page.getByText("Partial scan", { exact: true }).waitFor();
  assert.equal(await page.getByRole("link", { name: "View all in Devices", exact: true }).count(), 0);
  assert.equal(await page.getByRole("link", { name: "Open Devices", exact: true }).getAttribute("href"), "/console/devices");
  await control("partial-off");

  // Active hardware failure signals omit S/A/B tier letters; Temp column appears when a row carries a temperature.
  await page.route(overview, async (route) => {
    const resp = await route.fetch();
    const snap = await resp.json();
    snap.signals = [
      { signal: "percentage_used", label: "SSD endurance used", tier: "S", critical: 1, degraded: 0, devices: 1 },
      { signal: "disk_used_percent", label: "Disk almost full", tier: "B", critical: 0, degraded: 1, devices: 1 },
    ];
    if (snap.rows.length === 0) {
      snap.rows = [{
        id: "endpoint:browser-b", url: "/console/devices/endpoint:browser-b", freshness: "offline", freshnessLabel: "Offline",
        fixtureSource: false, hasSample: true, sequence: "9", ageLabel: "16m ago", ageSeconds: 960, marker: "80%",
        condition: "degraded", activeSignals: ["percentage_used"], flaggedSubsystems: ["storage"], reportingSubsystems: ["storage", "thermal"],
        readings: [
          { name: "CPU utilization", short: "CPU", value: "0", unit: "%" },
          { name: "Temperature", short: "Temp", value: "58", unit: "°C" },
        ],
      }];
    }
    await route.fulfill({ response: resp, json: snap });
  }, { times: 1 });
  await refresh();
  const signalsCard = page.locator('[data-dashboard-signals="true"]');
  await signalsCard.waitFor();
  const signalButtons = signalsCard.locator("button[aria-pressed]");
  assert.equal(await signalButtons.count(), 2);
  for (let i = 0; i < 2; i++) {
    const btnText = (await signalButtons.nth(i).innerText()).trim();
    const btnTitle = (await signalButtons.nth(i).getAttribute("title")) ?? "";
    assert.doesNotMatch(btnText, /^[SAB]\s/, "signal button must not render S/A/B tier letters");
    assert.doesNotMatch(btnTitle, /\b[SAB]-Tier\b/, "signal tooltip must not render S/A/B tier jargon");
  }
  await page.getByRole("table", { name: "Devices" }).getByRole("columnheader", { name: "Temp", exact: true }).waitFor();
  assert.match(await rows().nth(1).innerText(), /58°C/);

  await control("offline-b");
  await refresh();
  await queueDevice().waitFor();
  assert.equal(await page.getByText("Partial scan", { exact: true }).count(), 0);

  const documents = [];
  const recordDocument = (request) => {
    if (request.isNavigationRequest() && request.frame() === page.mainFrame()) documents.push(request.url());
  };
  page.on("request", recordDocument);
  const originalSidebar = await page.locator('[data-slot="sidebar-inner"]').elementHandle();
  await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "Devices", exact: true }).click();
  await page.locator('[data-console-chrome="ready"]').waitFor();
  await page.getByRole("table", { name: "Enrolled devices" }).waitFor();
  const header = page.locator("main > header");
  assert.equal(await header.getByRole("link", { name: "Fixture examples", exact: true }).count(), 0, "Fixture examples CTA must not appear in production header");
  assert.equal(await page.locator('a[href*="fixture="]').count(), 0, "production Devices list must not link to fixtures");
  await header.locator('[data-inventory-updated="true"]').getByText(/Last updated/i).waitFor();
  assert.doesNotMatch(await header.innerText(), /\bEvaluated \d{4}-\d{2}-\d{2}/);
  const mainNavigation = () => page.getByRole("navigation", { name: "Main navigation" });
  assert.equal(await mainNavigation().getByRole("link", { name: "Devices", exact: true }).getAttribute("aria-current"), "page");
  const inventorySearch = page.getByRole("searchbox", { name: "Filter enrolled devices" });
  await inventorySearch.fill("browser-b");
  assert.equal(await page.getByRole("table", { name: "Enrolled devices" }).getByRole("row").count(), 2);
  await page.route("**/console/api/hardware-identity?*", route => route.fulfill({ json: {
    serials_withheld: true, received_at: "2026-11-01T10:00:00Z", system: { manufacturer: "Example", model: "Desktop" },
    components: [{ id: "storage:disk-0", manufacturer: "Example", model: "Fixture SSD", part_number: "" }],
    incomplete_types: [], changes: [{ component_id: "storage:disk-0", kind: "replaced", seen_at: "2026-11-01T10:00:00Z" }],
  } }), { times: 1 });
  await inventorySearch.clear();
  await page.getByRole("link", { name: "endpoint:browser-b", exact: true }).click();
  assert.doesNotMatch(await summaryCards().innerText(), /\bSequence\b/, "Sequence must be demoted from top-level KPIs");
  await heading("Serial numbers and hardware changes").waitFor();
  const hardware = page.getByRole("table", { name: "Reported hardware" });
  await hardware.getByText("Fixture SSD").waitFor();
  assert.equal(await hardware.getByRole("columnheader", { name: "Serial number" }).count(), 0);
  await page.getByText("Recent hardware changes (1)").click();
  await page.getByText("storage:disk-0 replaced").waitFor();
  await page.getByRole("button", { name: "Signature and digest" }).click();
  await page.getByText("Request SHA-256", { exact: true }).waitFor();
  await page.getByText("Sequence", { exact: true }).waitFor();
  assert.equal(await page.getByRole("button", { name: "Manage device" }).count(), 0, "a viewer has no device actions");
  const deviceViews = () => page.getByRole("navigation", { name: "Device views" });
  await deviceViews().getByRole("link", { name: "History", exact: true }).click();
  await deviceViews().getByRole("link", { name: "History", exact: true }).and(page.locator('[aria-current="page"]')).waitFor();
  assert.equal(await deviceViews().getByRole("link", { name: "History", exact: true }).getAttribute("aria-current"), "page");
  const sectionViews = () => page.getByRole("navigation", { name: "Section views" });
  await mainNavigation().getByRole("link", { name: "Insights", exact: true }).click();
  await sectionViews().getByRole("link", { name: "Hardware", exact: true }).and(page.locator('[aria-current="page"]')).waitFor();
  await sectionViews().getByRole("link", { name: "Cohorts", exact: true }).click();
  await page.getByRole("table", { name: "Hierarchy devices" }).waitFor();
  await header.getByRole("button", { name: "Filters", exact: true }).click();
  const filters = page.getByRole("dialog", { name: "Filters" });
  await filters.getByLabel(/Page size/).fill("2");
  await filters.getByRole("button", { name: "Apply filters" }).click();
  await page.waitForURL(/\/console\/fleet\?.*limit=2/);
  await filters.waitFor({ state: "hidden" });
  await page.getByRole("table", { name: "Hierarchy devices" }).waitFor();
  const fleetTabs = page.getByRole("tablist", { name: "Fleet views" });
  await fleetTabs.getByRole("tab", { name: "Diagnostics" }).click();
  await heading("Fleet diagnostic history").waitFor();
  await sectionViews().getByRole("link", { name: "Model rounds", exact: true }).click();
  await page.getByRole("table", { name: "Federated rounds" }).waitFor();
  assert.equal(await mainNavigation().getByRole("link", { name: "Insights", exact: true }).getAttribute("aria-current"), "page");
  await mainNavigation().getByRole("link", { name: "Costs", exact: true }).click();
  await page.getByText("Find a replacement part price", { exact: true }).waitFor();
  assert.equal(await sectionViews().count(), 0, "a viewer sees one Costs page, so no section tabs");
  await page.goBack();
  await page.getByRole("table", { name: "Federated rounds" }).waitFor();
  await page.goForward();
  await page.getByText("Find a replacement part price", { exact: true }).waitFor();
  assert.deepEqual(await page.evaluate(() => window.dashboardPolicyViolations), []);
  await mainNavigation().getByRole("link", { name: "Needs action", exact: true }).click();
  await queueDevice().waitFor();
  assert.deepEqual(documents, [], "console links must use client navigation");
  assert.equal(await originalSidebar.evaluate((node) => node.isConnected), true, "sidebar must stay mounted");
  page.off("request", recordDocument);

  await page.goto(`${origin}/console/devices`);
  await page.locator('[data-console-chrome="ready"]').waitFor();
  const directSidebar = await page.locator('[data-slot="sidebar-inner"]').elementHandle();
  page.on("request", recordDocument);
  await mainNavigation().getByRole("link", { name: "Needs action", exact: true }).click();
  await queueDevice().waitFor();
  assert.deepEqual(documents, [], "a direct link must mount the same client workspace");
  assert.equal(await directSidebar.evaluate((node) => node.isConnected), true);
  page.off("request", recordDocument);

  const deviceOverview = `${origin}/console/devices/endpoint:browser-b`;
  await page.goto(deviceOverview);
  await page.locator('[data-console-chrome="ready"]').waitFor();
  const deviceTabs = await deviceViews().elementHandle();
  const historyTab = deviceViews().getByRole("link", { name: "History", exact: true });
  const deviceHistory = await historyTab.elementHandle();
  const historyResponse = Promise.withResolvers();
  const historyAPI = `${origin}/console/api/views/devices/endpoint:browser-b/history`;
  await page.route(historyAPI, async (route) => {
    await historyResponse.promise;
    await route.continue();
  }, { times: 1 });
  page.on("request", recordDocument);
  try {
    const historyRequest = page.waitForRequest(historyAPI);
    await historyTab.press("Enter");
    assert.equal((await historyRequest).isNavigationRequest(), false);
    assert.equal(await deviceViews().isVisible(), true);
    assert.equal(await page.getByText("Loading fleet status").count(), 0);
  } finally {
    historyResponse.resolve();
  }
  await deviceViews().getByRole("link", { name: "History", exact: true }).and(page.locator('[aria-current="page"]')).waitFor();
  await page.getByRole("navigation", { name: "History window" }).waitFor();
  assert.equal(await deviceTabs.evaluate((node) => node.isConnected), true);
  assert.equal(await deviceHistory.getAttribute("aria-current"), "page");
  assert.equal(await deviceHistory.evaluate((node) => node === document.activeElement), true);
  await page.goBack();
  await deviceViews().getByRole("link", { name: "Overview", exact: true }).and(page.locator('[aria-current="page"]')).waitFor();
  assert.deepEqual(documents, [], "device tab navigation must stay in the same document");
  page.off("request", recordDocument);
  await mainNavigation().getByRole("link", { name: "Needs action", exact: true }).click();
  await queueDevice().waitFor();

  for (const width of [390, 320]) {
    await page.setViewportSize({ width, height: 844 });
    await fits();
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: resolve(artifacts, "dashboard-mobile.png"), fullPage: true });
  // Narrow screens keep every column inside the table's own horizontal scroller instead of widening the page.
  assert.equal(await page.getByRole("table", { name: "Devices" }).evaluate((table) => getComputedStyle(table.closest('[data-slot="table-container"]')).overflowX), "auto");
  await page.getByRole("button", { name: "Toggle navigation" }).click();
  await page.getByRole("dialog", { name: "Sidebar" }).getByRole("link", { name: "Devices", exact: true }).waitFor();
  assert.equal(await page.evaluate(() => getComputedStyle(document.documentElement).overflowY), "hidden");
  await page.keyboard.press("Escape");
  await page.getByRole("dialog", { name: "Sidebar" }).waitFor({ state: "hidden" });
  await page.waitForFunction(() => document.activeElement?.getAttribute("data-slot") === "sidebar-trigger");
  assert.deepEqual(await page.evaluate(() => window.dashboardPolicyViolations), []);
  await page.setViewportSize({ width: 1440, height: 960 });

  await control("devices-outage");
  await refresh();
  await heading("Fleet status could not be loaded").waitFor();
  assert.equal(await queueDevice().count(), 0);
  await control("devices-restore");
  await page.getByRole("button", { name: "Try again", exact: true }).click();
  await queueDevice().waitFor();

  const showEmptyDashboard = async () => {
    await page.route(overview, route => route.fulfill({ json: {
      state: "empty", condition: null, evaluatedAt: new Date().toISOString(), counts: [], rows: [],
    } }));
    await page.goto(dashboard);
    await heading("No devices enrolled").waitFor();
    await page.unroute(overview);
  };
  const openOnboarding = page.getByRole("link", { name: "Open Onboarding", exact: true });
  await showEmptyDashboard();
  assert.equal(await openOnboarding.count(), 0);
  await control("expire");
  await refresh();
  await heading("Session expired").waitFor();
  assert.equal(await queueDevice().count(), 0);
  await control("admin");
  await signIn();
  await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "Admin", exact: true }).waitFor();

  // Admin healthy fleet includes replacement budget total, and empty or failed
  // sources degrade to one short fix line while remaining stats stay visible.
  await control("all-healthy");
  await control("predictions-healthy");
  await refresh();
  // refresh() only clicks; the sign-in render may already show the budget
  // link, so wait for content that exists only after this refresh lands.
  await summaryCards().filter({ hasText: "All clear" }).filter({ hasText: "1 replace · 1 repair" }).waitFor();
  assert.match(await summaryCards().innerText(), /Enrolled devices[\s\S]*3 \/ 3[\s\S]*All clear/);
  assert.match(await summaryCards().innerText(), /Replacement budget[\s\S]*580[\s\S]*1 replace · 1 repair/);
  assert.equal(await summaryCards().getByRole("link", { name: /Replacement budget/ }).getAttribute("href"), "/console/replacement-budget");
  assert.equal(await summaryCards().locator(":scope > div > div").count(), 0);
  await page.screenshot({ path: resolve(artifacts, "dashboard-healthy-admin.png"), fullPage: true });

  await control("predictions-empty");
  await control("budget-empty");
  await refresh();
  const sourceNotices = page.locator('[data-dashboard-source-notices="true"]');
  await sourceNotices.waitFor();
  assert.match(await summaryCards().innerText(), /Enrolled devices[\s\S]*3 \/ 3/);
  assert.match(await summaryCards().innerText(), /Last report/);
  assert.doesNotMatch(await summaryCards().innerText(), /Open predictions|Replacement budget/);
  assert.match(await sourceNotices.innerText(), /Predictions:.*No predictions recorded yet/);
  assert.match(await sourceNotices.innerText(), /Replacement budget:.*No replacement budget priced yet/);
  assert.equal(await sourceNotices.getByRole("link", { name: "Open devices", exact: true }).getAttribute("href"), "/console/devices");
  assert.equal(await sourceNotices.getByRole("link", { name: "Open budget", exact: true }).getAttribute("href"), "/console/replacement-budget");
  await page.screenshot({ path: resolve(artifacts, "dashboard-empty-source.png"), fullPage: true });

  await control("predictions-outage");
  await control("budget-restore");
  await refresh();
  await summaryCards().getByRole("link", { name: /Replacement budget/ }).waitFor();
  assert.match(await summaryCards().innerText(), /Enrolled devices[\s\S]*3 \/ 3/);
  assert.match(await sourceNotices.innerText(), /Predictions:.*Predictions could not be loaded/);
  assert.doesNotMatch(await sourceNotices.innerText(), /Replacement budget:/);
  await control("predictions-restore");
  await control("budget-restore");
  await control("offline-b");

  // Mock writes and the resulting name in reads. The auth fixture has no enrollment repository.
  let deviceName = "pilot-001";
  const nameURL = origin + "/console/api/devices/endpoint%3Abrowser-b/name";
  const names = [];
  await page.route(nameURL, async (route) => {
    const request = route.request();
    names.push({ method: request.method(), csrf: request.headers()["x-csrf-token"], body: request.postDataJSON() });
    if (names.length === 1) return route.fulfill({ status: 409, json: { reason: "device_name_taken" } });
    deviceName = request.postDataJSON().name;
    return route.fulfill({ json: { schema_version: "device-audit.device-name.v1", device_id: "endpoint:browser-b", name: deviceName } });
  });
  await page.route(overview, async (route) => {
    const response = await route.fetch();
    const snap = await response.json();
    snap.rows.find(row => row.id === "endpoint:browser-b").name = deviceName;
    await route.fulfill({ response, json: snap });
  });
  await refresh();
  await page.getByRole("button", { name: "Rename device pilot-001" }).click();
  const rename = page.getByRole("dialog", { name: "Rename device" });
  const input = rename.getByLabel("Device name", { exact: true });
  const save = rename.getByRole("button", { name: "Save name" });
  assert.equal(await input.inputValue(), "pilot-001");
  assert.ok(await save.isDisabled());
  await input.fill("pilot-");
  assert.ok(await save.isDisabled());
  await input.fill("pilot-002");
  await save.click();
  await rename.getByRole("alert").filter({ hasText: "already uses this name" }).waitFor();
  await page.screenshot({ path: resolve(artifacts, "dashboard-rename.png"), animations: "disabled" });
  await input.fill("pilot-front-desk");
  await input.press("Enter");
  const renamedLink = page.getByRole("link", { name: "pilot-front-desk", exact: true });
  assert.equal(await renamedLink.getAttribute("href"), "/console/devices/endpoint:browser-b");
  assert.equal(names.length, 2);
  assert.ok(names[1].csrf);
  assert.equal(names[1].method, "PUT");
  assert.deepEqual(names[1].body, { schema_version: "device-audit.device-name-update.v1", name: "pilot-front-desk" });
  await page.unroute(nameURL);
  await page.unroute(overview);

  await page.route(origin + "/console/api/views/devices", async (route) => {
    const response = await route.fetch();
    const view = await response.json();
    view.Inventory.Rows.find(row => row.ID === "endpoint:browser-b").Name = deviceName;
    await route.fulfill({ response, json: view });
  }, { times: 1 });
  await page.goto(origin + "/console/devices");
  await inventorySearch.fill("FRONT-DESK");
  await renamedLink.waitFor();
  assert.equal(await page.getByRole("table", { name: "Enrolled devices" }).getByRole("row").count(), 2);
  await inventorySearch.fill("browser-b");
  await page.route(origin + "/console/api/views/devices/endpoint:browser-b", async (route) => {
    const response = await route.fetch();
    const view = await response.json();
    view.Inventory.Detail.Name = deviceName;
    await route.fulfill({ response, json: view });
  }, { times: 1 });
  await renamedLink.click();
  await heading(deviceName).waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  await fits();
  await header.getByText("endpoint:browser-b", { exact: true }).waitFor();
  await header.getByRole("button", { name: "Rename device" }).click();
  assert.equal(await input.inputValue(), deviceName);
  await fits();
  await page.screenshot({ path: resolve(artifacts, "dashboard-rename-mobile.png"), animations: "disabled" });
  await page.route(nameURL, route => route.fulfill({ status: 403, body: "fresh sign-in required" }), { times: 1 });
  await input.fill("pilot-003");
  await save.click();
  const reauth = rename.getByRole("link", { name: "Sign in again" });
  assert.equal(await reauth.getAttribute("href"), "/auth/login?return_to=%2Fconsole%2Fdevices%2Fendpoint%3Abrowser-b");
  await input.press("Escape");
  await rename.waitFor({ state: "hidden" });
  assert.deepEqual(await page.evaluate(() => window.dashboardPolicyViolations), []);
  await page.setViewportSize({ width: 1440, height: 960 });

  // Serve the admin read models for onboarding.
  let complete = false;
  await page.route("**/admin/enrollment-settings", route => route.fulfill({ json: { origins: [origin], ca_pem: null } }));
  await page.route("**/admin/enrollment-installers", route => route.fulfill({ json: {
    installers: complete ? [{ id: "one", label: "Pilot", device_prefix: "pilot", uses: 1, max_uses: 2,
      expires_at: "2099-01-01T00:00:00Z", revoked_at: null }] : [],
  } }));
  await page.route("**/admin/enrollment-progress", route => route.fulfill({ json: {
    mesh_configured: complete, endpoint_reported: complete, deployment_ca_included: !complete,
  } }));
  await showEmptyDashboard();
  await page.getByRole("link", { name: "Open devices" }).waitFor();
  assert.equal(await openOnboarding.getAttribute("href"), "/console/onboarding");
  await page.screenshot({ path: resolve(artifacts, "dashboard-empty-admin.png"), fullPage: true });
  await openOnboarding.click();
  const checklist = page.getByRole("region", { name: "First device setup" });
  await checklist.waitFor();
  await page.getByText("This controller’s certificate authority is included automatically.", { exact: true }).waitFor();
  await page.getByLabel("Additional CA certificate").waitFor();
  assert.equal(await checklist.getByRole("listitem").count(), 3);
  assert.equal(await page.getByRole("button", { name: "Create installer", exact: true }).isEnabled(), true);
  assert.match(await checklist.innerText(), /1 of 4 complete[\s\S]*mesh[\s\S]*installer[\s\S]*Windows/);
  await page.getByLabel("Device prefix").fill("lab-a");
  await page.getByText("lab-a-001", { exact: true }).waitFor();
  await page.getByText("lab-a-front-desk", { exact: true }).waitFor();
  await page.screenshot({ path: resolve(artifacts, "onboarding-first-run.png"), fullPage: true });
  await page.route("**/admin/enrollment-settings", route =>
    route.fulfill({ status: 404, json: { reason: "enrollment_settings_required" } }), { times: 1 });
  await refresh();
  await checklist.getByText("Save the controller addresses").waitFor();
  assert.equal(await checklist.getByRole("listitem").count(), 4);
  assert.equal(await page.getByRole("button", { name: "Create installer", exact: true }).isDisabled(), true);
  // Done steps fold away; a finished checklist disappears.
  complete = true;
  await refresh();
  await checklist.waitFor({ state: "detached" });
  await page.getByLabel("Controller CA certificate").waitFor();

  // A device whose latest sample came from a fixture is still enrolled, so
  // an admin can still revoke it.
  await page.goto(`${origin}/console/devices/endpoint:browser-fixture`);
  await page.getByRole("button", { name: "Manage device" }).waitFor();

  // An admin revokes a device from its page. This fixture has no durable
  // repository, so the test answers the controller's revocation routes.
  let lifecycle = { state: "active" };
  let reads = 0;
  const revocations = [];
  await page.route((url) => url.pathname.startsWith("/console/api/devices/endpoint%3Abrowser-b/"), async (route) => {
    const request = route.request();
    if (request.method() === "GET") {
      // The first read fails, so the panel offers a retry, not setup advice.
      if (++reads === 1) return route.fulfill({ status: 503, body: "unavailable" });
      return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(lifecycle) });
    }
    revocations.push({ path: new URL(request.url()).pathname, csrf: request.headers()["x-csrf-token"], body: request.postDataJSON() });
    if (revocations.length === 1) return route.fulfill({ status: 503, body: "revocation unavailable; repeat the request to confirm the outcome" });
    lifecycle = revocations.length === 2 ? { state: "revoked" }
      : { state: "removed", evidence_cleanup: { scheduled_at: "2026-01-01T00:00:00Z", complete_after: "2026-02-01T00:00:00Z", completed_at: "2026-02-02T00:00:00Z" } };
    return route.fulfill({ status: 201, contentType: "application/json", body: "{}" });
  });
  await page.goto(`${origin}/console/devices/endpoint:browser-b`);
  await page.getByRole("button", { name: "Manage device" }).click();
  await page.getByRole("button", { name: "Try again" }).click();
  await page.getByText("Active. The controller accepts its reports.").waitFor();
  await page.getByRole("button", { name: "Revoke", exact: true }).click();
  await page.getByLabel("Ticket or incident reference").fill("INC-42");
  await page.getByRole("button", { name: "Revoke endpoint:browser-b" }).click();
  await page.getByRole("alert").filter({ hasText: "Submit it again" }).waitFor();
  await page.getByRole("button", { name: "Revoke endpoint:browser-b" }).click();
  await page.getByText("Revoked. The controller refuses its reports.").waitFor();
  // A revoked device can still be written off, or have its evidence removed.
  await page.getByRole("button", { name: "Retire", exact: true }).waitFor();
  await page.getByRole("button", { name: "Remove records", exact: true }).click();
  await page.getByLabel("Ticket or incident reference").fill("INC-43");
  await page.getByRole("button", { name: "Remove records endpoint:browser-b" }).click();
  await page.getByText(/^Removed\. Its audit evidence was deleted on /).waitFor();
  assert.equal(await page.getByRole("button", { name: "Retire", exact: true }).count(), 0);
  assert.equal(revocations.length, 3);
  assert.equal(revocations[2].path, "/console/api/devices/endpoint%3Abrowser-b/removal");
  assert.equal(revocations[2].body.schema_version, "device-audit.device-lifecycle-request.v1");
  assert.equal(revocations[1].path, "/console/api/devices/endpoint%3Abrowser-b/revocation");
  assert.ok(revocations[1].csrf);
  assert.deepEqual(revocations[1].body, { schema_version: "device-audit.device-revocation-request.v1", device_id: "endpoint:browser-b", reason_reference: "INC-42" });
  await page.unrouteAll();
  // Alerts page: loading, filters, keyboard use, viewer vs admin, acknowledge,
  // empty, error, and narrow screens (390px and 320px).
  await control("alerts-restore");
  const alertsLoadGate = Promise.withResolvers();
  await page.route(`${origin}/console/api/alerts*`, async (route) => {
    await alertsLoadGate.promise;
    await route.continue();
  }, { times: 1 });
  await page.locator("main > header").getByRole("link", { name: "Alerts (3 open)", exact: true }).click();
  await page.getByRole("status", { name: "Loading alerts" }).waitFor();
  alertsLoadGate.resolve();
  await heading("Alerts").waitFor();
  const alertsTable = page.getByRole("table", { name: "Alerts" });
  await alertsTable.waitFor();
  assert.equal(await alertsTable.getByRole("row").count(), 4); // header + 3 open alerts (including controller_ops for admin)
  await alertsTable.getByText("Controller ops", { exact: true }).waitFor();
  await alertsTable.getByRole("link", { name: "lab-b-002", exact: true }).first().waitFor();
  await alertsTable.getByText("endpoint:browser-b", { exact: true }).first().waitFor();
  await page.screenshot({ path: resolve(artifacts, "alerts-desktop-admin.png"), fullPage: true });

  // Filter by severity and kind via keyboard-labeled controls.
  await page.getByLabel("Severity", { exact: true }).selectOption("warning");
  await page.waitForFunction(() => document.querySelectorAll('table[aria-label="Alerts"] tbody tr').length === 1);
  await page.getByLabel("Severity", { exact: true }).selectOption("");
  await page.getByLabel("Kind", { exact: true }).selectOption("controller_ops");
  await page.waitForFunction(() => document.querySelectorAll('table[aria-label="Alerts"] tbody tr').length === 1);
  await page.getByRole("button", { name: "Clear", exact: true }).click();
  await page.waitForFunction(() => document.querySelectorAll('table[aria-label="Alerts"] tbody tr').length === 3);

  // Filter by device ID using keyboard Enter.
  const deviceFilter = page.getByLabel("Device ID", { exact: true });
  await deviceFilter.fill("endpoint:browser-b");
  await deviceFilter.press("Enter");
  await page.waitForFunction(() => document.querySelectorAll('table[aria-label="Alerts"] tbody tr').length === 2);
  await page.getByRole("button", { name: "Clear", exact: true }).click();
  await page.waitForFunction(() => document.querySelectorAll('table[aria-label="Alerts"] tbody tr').length === 3);

  // Admin acknowledges an alert -> state flips to Acknowledged with actor subject.
  await alertsTable.getByRole("button", { name: "Acknowledge", exact: true }).first().click();
  await alertsTable.getByText("by admin:browser", { exact: true }).waitFor();

  // Narrow screens on Alerts keep zero horizontal overflow.
  for (const width of [390, 320]) {
    await page.setViewportSize({ width, height: 844 });
    await fits();
  }
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: resolve(artifacts, "alerts-mobile.png"), fullPage: true });
  await page.setViewportSize({ width: 1440, height: 960 });

  // Empty and error states on Alerts page.
  await control("alerts-empty");
  await refresh();
  await heading("No open alerts").waitFor();
  await control("alerts-outage");
  await refresh();
  await heading("Alerts could not be loaded").waitFor();
  await control("alerts-restore");
  await page.getByRole("button", { name: "Try again", exact: true }).click();
  await alertsTable.waitFor();

  // Viewer on Alerts page sees no controller_ops option and no Acknowledge buttons.
  await control("expire");
  await control("viewer");
  await refresh();
  await heading("Session expired").waitFor();
  await page.locator('a[href^="/auth/login"]').filter({ visible: true }).click();
  await alertsTable.waitFor();
  assert.equal(await alertsTable.getByRole("row").count(), 3); // header + 2 device alerts
  assert.equal(await alertsTable.getByRole("button", { name: "Acknowledge", exact: true }).count(), 0);
  assert.equal(await page.getByLabel("Kind", { exact: true }).locator('option[value="controller_ops"]').count(), 0);
  assert.deepEqual(await page.evaluate(() => window.dashboardPolicyViolations), []);

  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: "Toggle navigation" }).click();
  await page.getByRole("dialog", { name: "Sidebar" }).waitFor();
  await page.getByRole("button", { name: "Account menu", exact: true }).click();
  await page.getByRole("menuitem", { name: "Sign out", exact: true }).waitFor();
  assert.deepEqual(await page.evaluate(() => window.dashboardPolicyViolations), []);
  await page.getByRole("menuitem", { name: "Sign out", exact: true }).click();
  await heading("Signed out").waitFor();
  assert.equal((await context.request.get(overview, { headers: { Accept: "application/json" } })).status(), 401);
  assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);
  assert.deepEqual(errors, []);
  console.log("PASS Next dashboard and shared navigation, device tabs, charts, fleet states, responsive layout, TLS sign-in and logout");
} finally {
  await browser.close();
}
