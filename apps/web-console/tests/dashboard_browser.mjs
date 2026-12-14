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
const refreshButton = () => page.getByRole("button", { name: "Refresh", exact: true });
const refresh = () => refreshButton().click();
const search = () => page.getByRole("searchbox", { name: "Search devices" });
const rows = () => page.getByRole("table", { name: "Devices" }).getByRole("row");
const freshChart = () => page.locator('[data-slot="chart"][aria-label="Fleet freshness distribution"]');
const conditionChart = () => page.locator('[data-slot="chart"][aria-label="Devices by component condition"]');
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
  await fixtureDevice().waitFor();
  assert.equal(page.url(), dashboard);
  assert.equal(await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "Admin", exact: true }).count(), 0);
  assert.match(await rows().nth(1).innerText(), /endpoint:browser-b\s+Offline/);
  assert.match(await rows().filter({ has: fixtureDevice() }).innerText(), /Fixture/);
  assert.match(await rows().nth(1).innerText(), /0%/);
  assert.match(await rows().nth(1).innerText(), /Unknown/);
  await freshChart().locator(".recharts-pie-sector path").first().waitFor();
  await page.evaluate(() => document.fonts.ready);
  const freshnessLabelOffset = await freshChart().locator("svg text").filter({ hasText: /%current/ }).evaluate((label) => {
    const sectors = [...label.ownerSVGElement.querySelectorAll(".recharts-pie-sector path")];
    const bounds = sectors.map((sector) => sector.getBoundingClientRect());
    const ringCenter = (Math.min(...bounds.map(({ top }) => top)) + Math.max(...bounds.map(({ bottom }) => bottom))) / 2;
    const { top, height } = label.getBoundingClientRect();
    return top + height / 2 - ringCenter;
  });
  assert.ok(Math.abs(freshnessLabelOffset) <= 4, `Freshness label is ${freshnessLabelOffset}px from the donut center`);
  const conditionBar = conditionChart().locator(".recharts-bar-rectangle path").last();
  await conditionBar.hover();
  await conditionChart().locator(".recharts-tooltip-wrapper").getByText("Not reported", { exact: true }).waitFor();
  await page.mouse.move(0, 0);
  assert.equal((await context.cookies()).find((cookie) => cookie.name === "__Host-device-audit-session").httpOnly, true);
  assert.deepEqual(await page.evaluate(() => window.dashboardPolicyViolations), []);
  await page.screenshot({ path: resolve(artifacts, "dashboard-desktop.png"), fullPage: true });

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
  await page.route(overview, async (route) => {
    await refreshGate.promise;
    await route.continue();
  }, { times: 1 });
  await refresh();
  await page.locator('main > [aria-busy="true"]').waitFor();
  assert.equal(await rows().count(), 2);
  assert.equal(await search().inputValue(), "browser-b");
  await freshChart().waitFor();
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
  await fixtureDevice().waitFor();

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
  await header.getByRole("link", { name: "Fixture examples", exact: true }).waitFor();
  assert.equal(await page.locator(".console-page-content").getByRole("link", { name: "Fixture examples", exact: true }).count(), 0);
  const mainNavigation = () => page.getByRole("navigation", { name: "Main navigation" });
  assert.equal(await mainNavigation().getByRole("link", { name: "Devices", exact: true }).getAttribute("aria-current"), "page");
  const inventorySearch = page.getByRole("searchbox", { name: "Filter enrolled devices" });
  await inventorySearch.fill("browser-b");
  assert.equal(await page.getByRole("table", { name: "Enrolled devices" }).getByRole("row").count(), 2);
  await inventorySearch.clear();
  await page.getByRole("link", { name: "endpoint:browser-b", exact: true }).click();
  await page.getByRole("button", { name: "Signature and digest" }).click();
  await page.getByText("Request SHA-256", { exact: true }).waitFor();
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
  await fixtureDevice().waitFor();
  assert.deepEqual(documents, [], "console links must use client navigation");
  assert.equal(await originalSidebar.evaluate((node) => node.isConnected), true, "sidebar must stay mounted");
  page.off("request", recordDocument);

  await page.goto(`${origin}/console/devices`);
  await page.locator('[data-console-chrome="ready"]').waitFor();
  const directSidebar = await page.locator('[data-slot="sidebar-inner"]').elementHandle();
  page.on("request", recordDocument);
  await mainNavigation().getByRole("link", { name: "Needs action", exact: true }).click();
  await fixtureDevice().waitFor();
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
  await fixtureDevice().waitFor();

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
  assert.equal(await fixtureDevice().count(), 0);
  await control("devices-restore");
  await page.getByRole("button", { name: "Try again", exact: true }).click();
  await fixtureDevice().waitFor();

  await control("expire");
  await refresh();
  await heading("Session expired").waitFor();
  assert.equal(await fixtureDevice().count(), 0);
  await control("admin");
  await signIn();
  await page.getByRole("navigation", { name: "Main navigation" }).getByRole("link", { name: "Admin", exact: true }).waitFor();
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
