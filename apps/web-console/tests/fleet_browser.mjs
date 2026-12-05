import assert from "node:assert/strict";
import { chromium, request as playwrightRequest } from "playwright-core";

const origin = process.argv[2];
const executablePath = process.env.BROWSER_PATH;
assert.ok(origin && executablePath, "usage: bun fleet_browser.mjs <baseURL> with BROWSER_PATH");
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

  await tabs(adminPage).getByRole("tab", { name: "Components" }).click();
  assert.match(await adminPage.locator("[data-cohort-duplicates-removed]").innerText(), /Current: 1/);
  const reportsChart = adminPage.locator('[data-slot="chart"][aria-label="Failure reports, unique and duplicates removed, per window"]');
  await reportsChart.locator(".recharts-bar-rectangle path").first().waitFor();

  await tabs(adminPage).getByRole("tab", { name: "Diagnostics" }).click();
  await adminPage.locator('a[href="/console/audit-manifests/man:browser:verified"]').first().waitFor();

  await open(adminPage, "/console/fleet?scope=group&group_id=group%3Awest");
  assert.equal(await adminPage.locator("[data-fleet-total-matching]").innerText(), "2");
  await open(adminPage, "/console/fleet?scope=network_segment&network_segment_id=seg%3Arack-a");
  assert.equal(await adminPage.locator("[data-fleet-total-matching]").innerText(), "2");
  await open(adminPage, "/console/fleet?scope=device&device_id=endpoint%3Abrowser-a");
  assert.equal(await adminPage.locator("[data-fleet-total-matching]").innerText(), "1");
  assert.equal(await adminPage.locator("[data-missing-model]").innerText(), "1");
  await open(adminPage, "/console/fleet?scope=group&group_id=group%3Aempty");
  await adminPage.locator('[data-empty-group="true"]').waitFor();

  await open(adminPage, "/console/devices/endpoint:browser-a");
  const detail = await adminPage.locator("#main").textContent();
  for (const text of ["group:west", "seg:rack-a", "PM9A3", "Missing model metadata"]) assert.ok(detail.includes(text), text);
  const drive = adminPage.locator(".component-list tbody tr").filter({ hasText: "PM9A3" });
  assert.equal(await drive.evaluate((row) => {
    const id = row.querySelector("td:first-child").getBoundingClientRect();
    const model = [...row.querySelectorAll("td")].find((cell) => cell.textContent.includes("PM9A3")).getBoundingClientRect();
    return Math.abs(id.top - model.top) < 5 && model.left > id.left;
  }), true, "component ID and model share a row on desktop");

  await adminPage.setViewportSize({ width: 320, height: 700 });
  await open(adminPage, "/console/fleet");
  assert.equal(await adminPage.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
  await admin.close();
  console.log("PASS Next fleet scopes, paging, charts, deduplication, component rows, admin links, and viewer restrictions");
} finally {
  await browser.close();
  await fixture.dispose();
}
