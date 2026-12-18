import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { chromium, request as playwrightRequest } from "playwright-core";

const origin = process.argv[2];
const executablePath = process.env.BROWSER_PATH;
assert.ok(origin && executablePath, "usage: bun fleet_browser.mjs <baseURL> with BROWSER_PATH");
const artifacts = resolve("../../../artifacts/console");
await mkdir(artifacts, { recursive: true });
const fixture = await playwrightRequest.newContext({ ignoreHTTPSErrors: true });
const browser = await chromium.launch({ executablePath, args: ["--no-sandbox"] });
const ready = page => page.locator("main > [aria-busy='false']").waitFor();
const control = async role => assert.equal((await fixture.post(origin + "/__test/" + role)).status(), 204);

async function login(role) {
  await control(role);
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 800 } });
  const page = await context.newPage();
  await page.goto(origin + "/auth/login?return_to=/console/fleet");
  await ready(page);
  return { context, page };
}
async function open(page, path) {
  assert.equal((await page.goto(origin + path)).status(), 200);
  await ready(page);
}
async function fleetView(context, query) {
  const result = await context.request.get(origin + "/console/api/views/fleet" + query);
  assert.equal(result.status(), 200);
  return (await result.json()).Fleet;
}
const table = page => page.getByRole("table", { name: "Hierarchy devices" });
const tabs = page => page.getByRole("tablist", { name: "Fleet views" });
const scopes = page => page.locator("main > header").getByRole("navigation", { name: "Fleet hierarchy scope" });
const selectedScope = (page, name) => scopes(page).getByRole("link", { name, exact: true }).and(page.locator('[aria-current="page"]'));

try {
  const { context: viewer, page } = await login("viewer");
  await open(page, "/console/fleet?limit=2");
  const viewerView = await fleetView(viewer, "?limit=2");
  assert.equal(viewerView.TotalMatching, 3);
  assert.equal(viewerView.Devices.length, 2);
  assert.equal(viewerView.Metadata.missing_inventory_devices, 1);
  assert.equal(viewerView.Metadata.components_without_model_count, 1);
  assert.equal(viewerView.DiagDedupEvidenceCount, 1);
  assert.equal(viewerView.DiagDuplicateRemovedCount, 2);
  assert.equal(viewerView.CohortsDenied, true);
  assert.equal(viewerView.Cohorts?.length ?? 0, 0);
  assert.equal(await table(page).getByRole("row").count(), 3);
  await tabs(page).getByRole("tab", { name: "Components" }).click();
  await page.getByText("Access denied", { exact: true }).waitFor();

  const session = await (await viewer.request.get(origin + "/auth/session")).json();
  const cohort = await viewer.request.post(origin + "/console/api/fleet/component-cohorts", {
    headers: { Origin: origin, "X-CSRF-Token": session.csrf_token },
    data: { schema: "device-audit.component-cohorts-request.v1" },
  });
  assert.equal(cohort.status(), 403);
  assert.equal((await viewer.request.get(origin + "/console/api/fleet/devices?deployment_id=deployment:other")).status(), 403);

  await tabs(page).getByRole("tab", { name: "Devices" }).click();
  await page.locator("[data-next-devices-page]").click();
  await page.waitForURL(/after=/);
  await ready(page);
  assert.equal(await table(page).getByRole("row").count(), 2);
  await viewer.close();

  const { context: admin, page: adminPage } = await login("admin");
  await open(adminPage, "/console/fleet?limit=2");
  const adminView = await fleetView(admin, "?limit=2");
  assert.equal(adminView.Cohorts.length, 1);
  assert.equal(adminView.BatchRecommendations.length, 1);
  assert.equal(adminView.CohortDenominators.current_duplicate_reports_removed, 1);
  assert.equal(adminView.CohortDenominators.baseline_duplicate_reports_removed, 0);
  await adminPage.locator('a[href="/console/devices/endpoint:browser-a/diagnostics"]').first().waitFor();
  await adminPage.locator('a[href="/console/devices/endpoint:browser-a/lifecycle"]').first().waitFor();
  assert.equal(await scopes(adminPage).evaluate((el) => el.scrollWidth <= el.clientWidth), true, "fleet scope tabs must wrap without horizontal scrolling");
  await adminPage.screenshot({ path: resolve(artifacts, "fleet-desktop.png"), fullPage: true });

  await tabs(adminPage).getByRole("tab", { name: "Components" }).click();
  assert.match(await adminPage.locator("[data-cohort-duplicates-removed]").innerText(), /Current: 1/);
  const reportsChart = adminPage.locator('[data-slot="chart"][aria-label="Failure reports, unique and duplicates removed, per window"]');
  await reportsChart.locator(".recharts-bar-rectangle path").first().waitFor();

  await tabs(adminPage).getByRole("tab", { name: "Diagnostics" }).click();
  await adminPage.locator('a[href="/console/audit-manifests/man:browser:verified"]').first().waitFor();

  const fleetTabs = await tabs(adminPage).elementHandle();
  const documentRequests = [];
  const recordNavigation = request => {
    if (request.isNavigationRequest() && request.frame() === adminPage.mainFrame()) documentRequests.push(request.url());
  };
  adminPage.on("request", recordNavigation);
  let resolveGroupResponse;
  const groupResponsePromise = new Promise(resolve => {
    resolveGroupResponse = resolve;
  });
  const groupAPI = url => url.pathname === "/console/api/views/fleet" && url.searchParams.get("scope") === "group";
  await adminPage.route(groupAPI, async route => {
    await groupResponsePromise;
    await route.continue();
  }, { times: 1 });
  try {
    const groupRequest = adminPage.waitForRequest(request => groupAPI(new URL(request.url())));
    await scopes(adminPage).getByRole("link", { name: "Group: group:west", exact: true }).press("Enter");
    await groupRequest;
    await adminPage.locator("main > [aria-busy='true']").waitFor();
    assert.ok(await selectedScope(adminPage, "Enterprise").isVisible());
    assert.ok(await tabs(adminPage).getByRole("tab", { name: "Diagnostics", selected: true }).isVisible());
    assert.equal(await adminPage.getByRole("status", { name: "Loading view" }).count(), 0);
  } finally {
    resolveGroupResponse();
  }
  await selectedScope(adminPage, "Group: group:west").waitFor();
  assert.equal(await adminPage.locator("[data-fleet-total-matching]").innerText(), "2");
  await scopes(adminPage).getByRole("link", { name: "Segment: seg:rack-a", exact: true }).click();
  await selectedScope(adminPage, "Segment: seg:rack-a").waitFor();
  assert.equal(await adminPage.locator("[data-fleet-total-matching]").innerText(), "2");
  await adminPage.goBack();
  await selectedScope(adminPage, "Group: group:west").waitFor();
  await adminPage.goForward();
  await selectedScope(adminPage, "Segment: seg:rack-a").waitFor();
  await scopes(adminPage).getByRole("link", { name: "Enterprise", exact: true }).click();
  await selectedScope(adminPage, "Enterprise").waitFor();
  assert.equal(await adminPage.locator("[data-fleet-total-matching]").innerText(), "3");
  assert.ok(await tabs(adminPage).getByRole("tab", { name: "Diagnostics", selected: true }).isVisible());
  assert.equal(await fleetTabs.evaluate(node => node.isConnected), true);
  assert.deepEqual(documentRequests, []);
  adminPage.off("request", recordNavigation);

  await open(adminPage, "/console/fleet?scope=device&device_id=endpoint%3Abrowser-a");
  assert.equal(await adminPage.locator("[data-fleet-total-matching]").innerText(), "1");
  assert.equal(await adminPage.locator("[data-missing-model]").innerText(), "1");
  await open(adminPage, "/console/fleet?scope=group&group_id=group%3Aempty");
  await adminPage.locator('[data-empty-group="true"]').waitFor();

  await open(adminPage, "/console/devices/endpoint:browser-a");
  const detail = await adminPage.locator("#main").textContent();
  for (const text of ["HP EliteBook 840 G8", "group:west", "seg:rack-a", "PM9A3", "Missing model metadata"]) assert.ok(detail.includes(text), text);
  assert.equal(await adminPage.locator('a[href^="/console/assistant"]').count(), 1, "device detail must show only one Assistant CTA");
  assert.doesNotMatch(await adminPage.locator('[data-slot="section-cards"]').innerText(), /\bSequence\b/, "Sequence must not appear in top KPI rail");
  assert.equal(await adminPage.locator(".component-list").getByText(/No model recorded, so no price|No manufacturer recorded, so no price/i).count(), 0, "component rows must not repeat pricing notices");
  const drive = adminPage.locator(".component-list tbody tr").filter({ hasText: "PM9A3" });
  assert.equal(await drive.evaluate((row) => {
    const id = row.querySelector("td:first-child").getBoundingClientRect();
    const model = [...row.querySelectorAll("td")].find((cell) => cell.textContent.includes("PM9A3")).getBoundingClientRect();
    return Math.abs(id.top - model.top) < 5 && model.left > id.left;
  }), true, "component ID and model share a row on desktop");

  await adminPage.setViewportSize({ width: 320, height: 700 });
  await open(adminPage, "/console/fleet");
  await selectedScope(adminPage, "Enterprise").waitFor();
  assert.equal(await scopes(adminPage).evaluate((el) => el.scrollWidth <= el.clientWidth), true, "fleet scope tabs must wrap at 320px without horizontal scrolling");
  assert.equal(await adminPage.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
  await admin.close();
  console.log("PASS Next fleet scopes, paging, charts, deduplication, component rows, admin links, and viewer restrictions");
} finally {
  await browser.close();
  await fixture.dispose();
}
