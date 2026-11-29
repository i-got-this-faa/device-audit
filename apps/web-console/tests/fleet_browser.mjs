import assert from "node:assert/strict";
import { chromium, request as playwrightRequest } from "playwright-core";

const baseURL = process.argv[2];
const browserPath = process.env.BROWSER_PATH;
if (!baseURL || !browserPath) {
  throw new Error("usage: node fleet_browser.mjs <baseURL> with BROWSER_PATH");
}

const controlContext = await playwrightRequest.newContext({ ignoreHTTPSErrors: true });
const control = async (path) => {
  const res = await controlContext.post(`${baseURL}/__test/${path}`);
  assert.equal(res.status(), 204, `control ${path} returned ${res.status()}`);
};

const browser = await chromium.launch({
  executablePath: browserPath,
  args: ["--no-sandbox"],
});

try {
  // 1. Viewer session: can inspect fleet hierarchy and diagnostics, cannot read cohorts/batch recommendations or lifecycle.
  await control("viewer");
  const viewerCtx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 800 } });
  const page = await viewerCtx.newPage();

  // Complete OIDC login cleanly onto /console/fleet first, then apply query parameters.
  await page.goto(`${baseURL}/console/fleet`, { waitUntil: "networkidle" });
  await page.goto(`${baseURL}/console/fleet?limit=2`, { waitUntil: "networkidle" });
  assert.match(await page.title(), /Fleet hierarchy/);
  await page.waitForSelector('[data-api-devices-state="ok"]');
  await page.waitForSelector('[data-api-diagnostics-state="ok"]');

  const viewerDevicesState = await page.textContent('[data-api-devices-state]');
  const viewerDiagState = await page.textContent('[data-api-diagnostics-state]');
  assert.match(viewerDevicesState, /HTTP 200 \(2 shown of 3; missing inventory=1, missing model=1\)/);
  assert.match(viewerDiagState, /HTTP 200 \(2 shown of 3; unique evidence=1, duplicates removed=2\)/);

  // Viewer sees access-denied banner for cohorts & batch recommendations and never receives cohort payload.
  const deniedBanner = await page.locator('[aria-label="Component cohorts access denied"]').textContent();
  assert.match(deniedBanner, /Access denied/);

  // Viewer API denied check (POST /console/api/fleet/component-cohorts -> 403; wrong deployment_id -> 403).
  const viewerAPIDenials = await page.evaluate(async () => {
    const csrf = document.querySelector('form[action="/auth/logout"] input[name="_csrf"]').value;
    const cohortRes = await fetch("/console/api/fleet/component-cohorts", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify({ schema: "device-audit.component-cohorts-request.v1" }),
    });
    const wrongDepRes = await fetch("/console/api/fleet/devices?deployment_id=deployment:other", {
      credentials: "same-origin",
    });
    return { cohortStatus: cohortRes.status, wrongDepStatus: wrongDepRes.status };
  });
  assert.equal(viewerAPIDenials.cohortStatus, 403);
  assert.equal(viewerAPIDenials.wrongDepStatus, 403);

  // Test bounded pagination on devices from the UI link.
  await page.click('[data-next-devices-page]');
  await page.waitForLoadState("networkidle");
  await page.waitForSelector('[data-api-devices-state="ok"]');
  assert.match(await page.textContent('[data-api-devices-state]'), /HTTP 200 \(1 shown of 3/);
  await viewerCtx.close();

  // 2. Administrator session: full hierarchy scopes, cohorts, batch recommendations, dedup, empty group, and device detail links.
  await control("admin");
  const adminCtx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 800 } });
  const adminPage = await adminCtx.newPage();

  // Enterprise view: authenticate as admin cleanly on /console/fleet, then check pagination & all 4 APIs.
  await adminPage.goto(`${baseURL}/console/fleet`, { waitUntil: "networkidle" });
  await adminPage.goto(`${baseURL}/console/fleet?limit=2`, { waitUntil: "networkidle" });
  await adminPage.waitForSelector('[data-api-devices-state="ok"]');
  await adminPage.waitForSelector('[data-api-diagnostics-state="ok"]');
  await adminPage.waitForSelector('[data-api-cohorts-state="ok"]');
  await adminPage.waitForSelector('[data-api-batch-state="ok"]');

  const cohortAPIStatus = await adminPage.textContent('[data-api-cohorts-state]');
  const batchAPIStatus = await adminPage.textContent('[data-api-batch-state]');
  assert.match(cohortAPIStatus, /HTTP 200 \(1 cohort\(s\); duplicates removed cur=1 base=0\)/);
  assert.match(batchAPIStatus, /HTTP 200 \(1 recommendation\(s\)/);

  const dupSummary = await adminPage.textContent('[data-cohort-duplicates-removed]');
  assert.match(dupSummary, /Current: 1/);

  // Verify direct links to diagnostics, lifecycle reports, and audit manifest verification exist.
  assert.ok(await adminPage.locator('a[href="/console/devices/endpoint:browser-a/diagnostics"]').first().isVisible());
  assert.ok(await adminPage.locator('a[href="/console/devices/endpoint:browser-a/lifecycle"]').first().isVisible());
  assert.ok(await adminPage.locator('a[href="/console/audit-manifests/man:browser:verified"]').first().isVisible());

  // Group filter scope (`group:west`).
  await adminPage.goto(`${baseURL}/console/fleet?scope=group&group_id=group%3Awest`, { waitUntil: "networkidle" });
  await adminPage.waitForSelector('[data-api-cohorts-state="ok"]');
  assert.equal(await adminPage.textContent('[data-fleet-total-matching]'), "2");

  // Network-segment filter scope (`seg:rack-a`).
  await adminPage.goto(`${baseURL}/console/fleet?scope=network_segment&network_segment_id=seg%3Arack-a`, { waitUntil: "networkidle" });
  await adminPage.waitForSelector('[data-api-cohorts-state="ok"]');
  assert.equal(await adminPage.textContent('[data-fleet-total-matching]'), "2");

  // Single-device scope (`endpoint:browser-a`).
  await adminPage.goto(`${baseURL}/console/fleet?scope=device&device_id=endpoint%3Abrowser-a`, { waitUntil: "networkidle" });
  await adminPage.waitForSelector('[data-api-devices-state="ok"]');
  assert.equal(await adminPage.textContent('[data-fleet-total-matching]'), "1");
  assert.equal(await adminPage.textContent('[data-missing-model]'), "1");

  // Empty group scope renders explicit empty group banner and 0 matches.
  await adminPage.goto(`${baseURL}/console/fleet?scope=group&group_id=group%3Aempty`, { waitUntil: "networkidle" });
  await adminPage.waitForSelector('[data-api-devices-state="ok"]');
  assert.ok(await adminPage.locator('[data-empty-group="true"]').isVisible());
  assert.match(await adminPage.textContent('[data-api-devices-state]'), /\(empty group\)/);

  // Device detail page displays durable component inventory and links back into fleet scopes.
  await adminPage.goto(`${baseURL}/console/devices/endpoint:browser-a`, { waitUntil: "networkidle" });
  const detailText = await adminPage.locator('#main').textContent();
  assert.match(detailText, /group:west/);
  assert.match(detailText, /seg:rack-a/);
  assert.match(detailText, /PM9A3/);
  assert.match(detailText, /Missing model metadata/);

  // Narrow 320px layout has no horizontal overflow on /console/fleet.
  await adminPage.setViewportSize({ width: 320, height: 700 });
  await adminPage.goto(`${baseURL}/console/fleet`, { waitUntil: "networkidle" });
  await adminPage.waitForSelector('[data-api-cohorts-state="ok"]');
  const overflow = await adminPage.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
  assert.equal(overflow, false, "320px fleet layout must not overflow horizontally");

  await adminCtx.close();

  // 3. No-JavaScript navigation still renders full hierarchy, cohorts, and diagnostic links.
  const noJSCtx = await browser.newContext({ ignoreHTTPSErrors: true, javaScriptEnabled: false });
  const noJSPage = await noJSCtx.newPage();
  await noJSPage.goto(`${baseURL}/console/fleet`, { waitUntil: "domcontentloaded" });
  await noJSPage.goto(`${baseURL}/console/fleet?scope=group&group_id=group%3Awest`, { waitUntil: "domcontentloaded" });
  const noJSText = await noJSPage.locator('#main').textContent();
  assert.match(noJSText, /Enrolled devices in scope/);
  assert.match(noJSText, /Component failure cohorts/);
  assert.match(noJSText, /PM9A3/);
  await noJSCtx.close();

  console.log("PASS fleet hierarchy, component trends, batch recommendations, dedup, empty group, missing metadata and denied scopes");
} finally {
  await controlContext.dispose();
  await browser.close();
}
