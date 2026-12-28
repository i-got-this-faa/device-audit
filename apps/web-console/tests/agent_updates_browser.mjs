import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const origin = process.argv[2];
const browser = await chromium.launch({ executablePath: process.env.BROWSER_PATH, headless: true });
const report = {
  window_utc: "", outside_window: false,
  version: "v1.3.0", problem: "", automatic: true, approved_version: "", changed_at: null, paused: true,
  current: 6, waiting: 1, updating: 0, failed: 2, manual: 1,
  devices: [
    { id: "endpoint:browser-a", name: "lab-one", version: "v1.2.1", state: "failed", reason: "start_failed" },
    { id: "endpoint:browser-b", name: "lab-two", version: "v1.2.1", state: "failed", reason: "unfinished" },
    { id: "endpoint:browser-c", name: "lab-three", version: "v1.2.1", state: "waiting", reason: "" },
    { id: "endpoint:browser-d", name: "mac-four", version: "v1.1.0", state: "manual", reason: "" },
  ],
};
try {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 375, height: 900 } });
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  const errors = [], sent = [];
  page.on("pageerror", error => errors.push(error.message));
  await context.route("**/console/api/agent-updates*", route => {
    if (route.request().method() === "GET") {
      const params = new URL(route.request().url()).searchParams;
      const filter = params.get("state");
      const devices = report.devices.filter(d => !filter || d.state === filter);
      const offset = Number(params.get("offset"));
      return route.fulfill({ json: { ...report, matched: devices.length, devices: devices.slice(offset, offset + Number(params.get("limit"))) } });
    }
    const body = route.request().postDataJSON();
    sent.push(body);
    if ("window_utc" in body) {
      report.window_utc = body.window_utc;
      report.outside_window = Boolean(body.window_utc);
      return route.fulfill({ status: 204 });
    }
    report.automatic = body.automatic;
    report.approved_version = body.approve ?? "";
    return route.fulfill({ status: 204 });
  });
  await context.route("**/console/api/agent-updates/retry", route => {
    sent.push("retry");
    Object.assign(report, { paused: false, failed: 0, waiting: 3, devices: report.devices.map(d => d.state === "failed" ? { ...d, state: "waiting", reason: "" } : d) });
    return route.fulfill({ status: 204 });
  });

  assert.equal((await context.request.post(origin + "/__test/viewer")).status(), 204);
  await page.goto(origin + "/auth/login?return_to=%2Fconsole%2Fagent-updates");
  await page.getByText("Agent updates require a deployment administrator.").waitFor();
  assert.equal((await context.request.post(origin + "/__test/admin")).status(), 204);
  await page.goto(origin + "/auth/login?return_to=%2Fconsole%2Fagent-updates");

  await page.getByText("v1.3.0 is paused").waitFor();
  const table = page.getByRole("table", { name: "Devices with an older agent" });
  assert.match(await table.innerText(), /lab-one[\s\S]*Failed[\s\S]*old one was put back[\s\S]*lab-two[\s\S]*Failed[\s\S]*has not reported[\s\S]*lab-three[\s\S]*Paused[\s\S]*mac-four[\s\S]*By hand/);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  if (process.env.SCREENSHOT_DIR) await page.screenshot({ path: process.env.SCREENSHOT_DIR + "/agent-updates-phone.png", fullPage: true });

  for (let i = 0; i < 8; i++) {
    report.devices.unshift({ ...report.devices.at(-2), id: "endpoint:extra-" + i, name: "extra-" + i });
    report.waiting++;
  }
  await page.reload();
  await page.getByRole("button", { name: "Go to next page" }).click();
  await table.getByText("mac-four").waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  await page.getByLabel("Update status").selectOption("failed");
  await table.getByText("lab-one").waitFor();
  assert.doesNotMatch(await table.innerText(), /mac-four|extra-/);
  assert.match(await table.innerText(), /lab-two/);
  report.devices.splice(0, 8);
  report.waiting = 1;
  await page.getByLabel("Update status").selectOption("");
  await table.getByText("mac-four").waitFor();
  await page.getByRole("button", { name: "Try again on all devices" }).click();
  await page.getByText("v1.3.0 is approved").waitFor();
  assert.doesNotMatch(await table.innerText(), /Failed|Paused/);
  // Turning automatic updates off keeps the running rollout going.
  await page.getByLabel("New versions").selectOption("manual");
  await page.getByRole("button", { name: "Withdraw approval of v1.3.0" }).click();
  await page.getByText("v1.3.0 waits for your approval").waitFor();
  assert.match(await table.innerText(), /Not approved/);
  await page.getByRole("button", { name: "Approve v1.3.0" }).click();
  await page.getByText("v1.3.0 is approved").waitFor();
  await page.getByLabel("New versions").selectOption("automatic");
  await page.getByText("Each controller upgrade also updates the agents.").waitFor();
  assert.deepEqual(sent, ["retry", { automatic: false, approve: "v1.3.0" }, { automatic: false }, { automatic: false, approve: "v1.3.0" }, { automatic: true }]);
  await page.getByLabel("Start (UTC)").fill("22:00");
  await page.getByLabel("End (UTC)").fill("22:00");
  assert.equal(await page.getByRole("button", { name: "Save window" }).isDisabled(), true);
  await page.getByLabel("End (UTC)").fill("02:00");
  await page.getByRole("button", { name: "Save window" }).click();
  await page.getByText("Daily from 22:00 to 02:00 UTC.").waitFor();
  assert.match(await table.innerText(), /Scheduled/);
  await page.getByRole("button", { name: "Clear window" }).click();
  await page.getByText("Updates can start at any time.").waitFor();
  assert.deepEqual(sent.slice(-2), [{ window_utc: "22:00-02:00" }, { window_utc: "" }]);
  assert.deepEqual(errors, []);
  await context.close();
  console.log("PASS administrators see, approve, pause and retry agent updates");
} finally {
  await browser.close();
}
