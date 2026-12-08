import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { chromium, request as playwrightRequest } from "playwright-core";

const origin = process.argv[2];
const executablePath = process.env.BROWSER_PATH;
assert.ok(origin && executablePath, "usage: bun insights_browser.mjs <baseURL> with BROWSER_PATH");
const artifacts = resolve("../../../artifacts/console");
await mkdir(artifacts, { recursive: true });
const fixture = await playwrightRequest.newContext({ ignoreHTTPSErrors: true });
const browser = await chromium.launch({ executablePath, args: ["--no-sandbox"] });
const ready = page => page.locator("main > [aria-busy='false']").waitFor();
const control = async role => assert.equal((await fixture.post(origin + "/__test/" + role)).status(), 204);
const cards = page => page.locator('[data-slot="section-cards"]');
const cohortRows = page => page.getByRole("table", { name: /^Issue rates by / }).getByRole("row");

async function login(role, path) {
  await control(role);
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 } });
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.goto(origin + "/auth/login?return_to=" + encodeURIComponent(path));
  await ready(page);
  return { context, page, errors };
}

try {
  const { context, page, errors } = await login("viewer", "/console/insights");
  await page.getByRole("heading", { name: "Hardware insights" }).first().waitFor();
  await page.locator('[data-insights-console="true"]').waitFor();
  await page.screenshot({ path: resolve(artifacts, "insights-makers-1280.png"), fullPage: true });
  // testdata/fleet-100.json over 90 days: acer has the highest issue rate, dell the lowest.
  assert.match(await cards(page).innerText(), /Most issues\s*acer[\s\S]*Fewest issues\s*dell/);
  assert.equal(await cohortRows(page).count(), 6, "header plus acer, asus, dell, hp and lenovo");
  const chartText = await page.locator('[aria-label="Issue rate by maker"]').innerText();
  const order = ["acer", "asus", "lenovo", "hp", "dell"].map(maker => chartText.indexOf(maker));
  assert.deepEqual(order, [...order].sort((a, b) => a - b), chartText);
  assert.match(await cohortRows(page).filter({ hasText: "acer" }).innerText(), /Similar \(1\.5×\)/);
  assert.match(chartText, /400\.0[\s\S]*314\.2[\s\S]*306\.9[\s\S]*210\.5[\s\S]*195\.4/);

  // Failing hardware, its causes, and the replacement projection.
  const parts = await page.locator('[aria-label="Issue rate by hardware part"]').innerText();
  assert.ok(parts.indexOf("Storage") < parts.indexOf("Battery") && parts.indexOf("Battery") < parts.indexOf("Memory (RAM)"), parts);
  assert.match(parts, /22 devices[\s\S]*11 devices[\s\S]*2 devices/);
  const storageCauses = page.getByRole("region", { name: /^Storage/ }).getByRole("listitem");
  assert.match(await storageCauses.first().innerText(), /^Disk almost full\s*34% of days/);
  assert.match(await page.getByRole("region", { name: /^Battery/ }).innerText(), /Battery capacity worn\s*100% of days/);
  const outlook = page.locator('[data-replacement-outlook="true"]');
  assert.equal(await outlook.locator('[data-wear-gauge="battery_health"] [data-wear-median]').innerText(), "2.5 years");
  assert.equal(await outlook.locator('[data-wear-gauge="storage_endurance_used"] [data-wear-median]').innerText(), "3.7 years");
  assert.match(await outlook.locator('[data-wear-gauge="battery_health"]').innerText(), /Past threshold\s*3[\s\S]*Within 5 years\s*27[\s\S]*Beyond 5 years or not wearing\s*5/);
  const replacement = page.getByRole("table", { name: "Replacement outlook by maker" });
  const acer = replacement.getByRole("row").filter({ hasText: "acer" });
  assert.match(await acer.innerText(), /acer\s*Storage[\s\S]*3\.4 years[\s\S]*2\.8 years[\s\S]*\s2\s*$/);

  // Choosing a maker narrows the model list; comparing by model ranks dell's lines.
  const models = page.getByLabel("Model", { exact: true });
  assert.equal(await models.isDisabled(), true);
  await page.getByLabel("Maker", { exact: true }).selectOption("dell");
  await page.waitForURL(/manufacturer=dell/);
  await models.locator("option", { hasText: "latitude 5450" }).waitFor({ state: "attached" });
  await ready(page);
  const dellModels = await models.locator("option").allTextContents();
  assert.equal(dellModels[0], "All models");
  assert.ok(dellModels.includes("poweredge r760xa") && dellModels.includes("optiplex 7020"), dellModels.join());
  await page.getByRole("radio", { name: "Model", exact: true }).click();
  await page.waitForURL(/group_by=model/);
  await page.getByRole("heading", { name: "Every model" }).waitFor();
  await ready(page);
  assert.match(await cards(page).innerText(), /Most issues\s*dell latitude 5450[\s\S]*Fewest issues\s*dell poweredge r760xa/);
  // The table pages at 10 rows; its footer counts every dell model.
  await page.getByText(`${dellModels.length - 1} rows`, { exact: true }).first().waitFor();
  assert.equal(await cohortRows(page).count(), 11, "header plus the first page");

  // A model filter keeps only that line. The dataset has no manufacture years.
  await models.selectOption("latitude 5450");
  await page.waitForURL(/model=latitude\+5450|model=latitude%205450/);
  await page.getByText("Needs two ranked groups").first().waitFor();
  await ready(page);
  assert.equal(await cohortRows(page).count(), 2);
  assert.deepEqual(await page.getByLabel("Year of manufacture").locator("option").allTextContents(), ["All years"]);
  assert.equal(await page.locator('[data-replacement-outlook="true"] [data-wear-gauge="battery_health"] [data-wear-median]').innerText(), "21 months");

  await page.goto(origin + "/console/insights?model=latitude+5450");
  await ready(page);
  await page.getByRole("heading", { name: "These filters are not valid" }).waitFor();

  for (const width of [375, 320]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto(origin + "/console/insights?manufacturer=dell&group_by=model");
    await ready(page);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    assert.ok(overflow <= 0, `horizontal page scroll at ${width}px: ${overflow}`);
    if (width === 375) await page.screenshot({ path: resolve(artifacts, "insights-models-375.png"), fullPage: true });
  }
  assert.deepEqual(errors, []);
  await context.close();
  console.log("PASS hardware insights: maker ranking, failing hardware, causes, replacement outlook, model filters, invalid filters, 320px layout");

} finally {
  await browser.close();
  await fixture.dispose();
}
