import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const origin = process.argv[2];
const browser = await chromium.launch({ executablePath: process.env.BROWSER_PATH, headless: true });
const summary = (...ratings) => {
  const answers = ratings.reduce((a, b) => a + b, 0);
  return { ratings, answers, average: answers ? ratings.reduce((a, n, i) => a + n * (i + 1), 0) / answers : null };
};
const report = {
  schedules: [{ id: "a".repeat(32), every_days: 30, times: ["09:30", "14:00"], all_devices: true, created_at: new Date().toISOString(), closes_at: null, eligible: 3, answered: 2 }],
  current: summary(1, 1, 0, 1, 1), previous: summary(0, 0, 0, 2, 0), issues: { heat_or_noise: 2 },
  models: [{ manufacturer: "Dell", model: "OptiPlex 7010", devices: 2, current: summary(1, 1, 0, 0, 0), previous: summary(0, 0, 0, 2, 0) }],
  devices: [{ id: "endpoint:browser-a", name: "lab-one", manufacturer: "Dell", model: "OptiPlex 7010", rating: 1, issue: "heat_or_noise", received_at: new Date().toISOString(), current: summary(1, 0, 0, 0, 0) }],
};
try {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 375, height: 900 } });
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  const errors = [], sent = [];
  page.on("pageerror", error => errors.push(error.message));
  await context.route("**/console/api/performance-feedback*", route => {
    if (route.request().method() === "GET") return route.fulfill({ json: report });
    sent.push(route.request().postDataJSON());
    return route.fulfill({ status: 201, json: { id: "b".repeat(32) } });
  });
  await context.route("**/console/api/performance-feedback/stop", route => {
    sent.push(route.request().postDataJSON());
    report.schedules = [];
    return route.fulfill({ status: 204 });
  });

  assert.equal((await context.request.post(origin + "/__test/viewer")).status(), 204);
  await page.goto(origin + "/auth/login?return_to=%2Fconsole%2Ffeedback");
  await page.getByText("User feedback requires a deployment administrator.").waitFor();
  assert.equal((await context.request.post(origin + "/__test/admin")).status(), 204);
  await page.goto(origin + "/auth/login?return_to=%2Fconsole%2Ffeedback");

  await page.getByText("3.0 / 5").first().waitFor();
  assert.match(await page.getByRole("table", { name: "Lowest rated devices" }).innerText(), /lab-one[\s\S]*Very slow[\s\S]*Hot or loud/);
  assert.match(await page.getByRole("table", { name: "Ratings by model" }).innerText(), /1\.5 \/ 5[\s\S]*4\.0 \/ 5/);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);

  await page.getByRole("button", { name: "Ask now", exact: true }).click();
  await page.getByText(/^Question sent\./).waitFor();
  await page.getByLabel("When").selectOption("repeat");
  await page.getByLabel("Repeat every (days)").fill("7");
  await page.getByRole("button", { name: "Add time" }).click();
  await page.getByLabel("Time 1", { exact: true }).fill("14:00");
  await page.getByRole("button", { name: "Add time" }).click();
  await page.getByLabel("Time 2", { exact: true }).fill("09:30");
  await page.getByLabel("Devices", { exact: true }).selectOption("some");
  await page.getByRole("checkbox", { name: /endpoint:browser-a/ }).check();
  await page.getByRole("button", { name: "Save schedule" }).click();
  await page.getByText("Schedule saved.").waitFor();
  await page.getByRole("button", { name: /^Stop asking every 30 days at 09:30, 14:00/ }).click();
  await page.getByText("No active questions.").waitFor();
  assert.deepEqual(sent, [
    { all_devices: true, devices: [], open_hours: 24 },
    { all_devices: false, devices: ["endpoint:browser-a"], every_days: 7, times: ["09:30", "14:00"] },
    { id: "a".repeat(32) },
  ]);
  assert.deepEqual(errors, []);
  await context.close();
  console.log("PASS administrators ask for ratings now or on a schedule, and read the results");
} finally {
  await browser.close();
}
