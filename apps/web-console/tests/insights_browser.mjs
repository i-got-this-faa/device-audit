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
const cohortRows = page => page.getByRole("table", { name: /^Hardware breakdown by / }).getByRole("row");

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
  const startup = page.getByText("Windows startup", { exact: true }).locator("..").locator("..");
  assert.match(await startup.innerText(), /32.0 s[\s\S]*90.4 s[\s\S]*10 of 12 starts/);
  await page.screenshot({ path: resolve(artifacts, "insights-makers-1280.png"), fullPage: true });

  assert.equal(await page.locator("#insights-class").isVisible(), false);
  assert.equal(await page.locator("#insights-window").isVisible(), false);
  assert.equal(await page.locator("#insights-year").isVisible(), false);
  assert.equal(await page.getByRole("columnheader", { name: /same type/ }).count(), 0);
  // testdata/fleet-100.json over 90 days: Acer has the highest issue rate, Dell the lowest.
  assert.match(await cards(page).innerText(), /Most issues[\s\S]*Acer[\s\S]*Fewest issues[\s\S]*Dell/);
  const splitText = await page.locator('[data-device-split="true"]').innerText();
  assert.match(splitText, /36\s*laptops[\s\S]*32\s*desktops[\s\S]*27\s*servers/);

  // Data-driven insights & next steps cards with Prev/Next navigation.
  const tipsSection = page.locator('[data-insights-tips="true"]');
  const firstTipsPage = await tipsSection.innerText();
  assert.match(firstTipsPage, /1–3 of \d+/);
  assert.match(firstTipsPage, /Acer batteries fail [\d.]+× more than other makers/);
  const actions = await tipsSection.getByRole("button", { name: /^Inspect/ }).allTextContents();
  await tipsSection.getByRole("button", { name: "Next insights" }).click();
  actions.push(...await tipsSection.getByRole("button", { name: /^Inspect/ }).allTextContents());
  assert.equal(actions.length, new Set(actions).size);
  const secondTipsPage = await tipsSection.innerText();
  assert.notEqual(secondTipsPage, firstTipsPage);
  await tipsSection.getByRole("button", { name: "Previous insights" }).click();
  assert.equal(await cohortRows(page).count(), 6, "header plus Acer, ASUS, Dell, HP, and Lenovo");
  const chartText = await page.locator('[aria-label="Issue rate by maker"]').innerText();
  const order = ["Acer", "ASUS", "Lenovo", "HP", "Dell"].map(maker => chartText.indexOf(maker));
  assert.ok(order.every(index => index >= 0), chartText);
  assert.deepEqual(order, [...order].sort((a, b) => a - b), chartText);
  assert.match(chartText, /400\.0[\s\S]*314\.2[\s\S]*306\.9[\s\S]*210\.5[\s\S]*195\.4/);

  // Unified breakdown table has issue rate, vs. fleet, top issue, and replacement projections.
  const acerRow = await cohortRows(page).filter({ hasText: "Acer" }).innerText();
  assert.match(acerRow, /Acer[\s\S]*400\.0[\s\S]*1\.5×[\s\S]*Storage[\s\S]*3\.4 years[\s\S]*2\.8 years[\s\S]*2\s*$/);

  // Failing hardware donut breakdown, interactive causes chart, signals toggle, and replacement outlook.
  const parts = await page.locator('[aria-label="Issue rate by hardware part"]').innerText();
  assert.ok(parts.indexOf("Storage") < parts.indexOf("Battery") && parts.indexOf("Battery") < parts.indexOf("Memory (RAM)"), parts);
  assert.match(parts, /22 devices[\s\S]*11 devices[\s\S]*2 devices/);

  // Filtering causes by Storage shows percentages of Storage issue days.
  await page.locator('[aria-label="Issue rate by hardware part"] button', { hasText: "Storage" }).click();
  const storageCausesText = await page.locator('[aria-label="Top failure causes"]').innerText();
  assert.match(storageCausesText, /Disk almost full[\s\S]*34%/);

  // Switching Failing hardware to Signals shows evaluated signal layers.
  await page.getByRole("radio", { name: "Signals", exact: true }).click();
  const signalsText = await page.locator('[aria-label="Fleet issue rate by signal"]').innerText();
  assert.match(signalsText, /Hardware wear[\s\S]*Thermal & load/);
  assert.match(signalsText, /277\.4[\s\S]*73\.7/);
  await page.getByRole("radio", { name: "Parts", exact: true }).click();

  const outlook = page.locator('[data-replacement-outlook="true"]');
  assert.equal(await outlook.locator('[data-wear-gauge="battery_health"] [data-wear-median]').innerText(), "2.5 years");
  assert.equal(await outlook.locator('[data-wear-gauge="storage_endurance_used"] [data-wear-median]').innerText(), "3.7 years");
  assert.match(await outlook.locator('[data-wear-gauge="battery_health"]').innerText(), /3 due now[\s\S]*1\.0% \/ mo[\s\S]*35 \/ 35/);

  // Each hardware row links directly to the filtered Devices list instead of one example device.
  assert.equal(await page.getByRole("link", { name: "Example device" }).count(), 0);
  const hpDevicesLink = cohortRows(page).filter({ hasText: "HP" }).getByRole("link", { name: /^View \d+ devices?$/ });
  await hpDevicesLink.click();
  await page.waitForURL(/\/console\/devices\?manufacturer=hp$/);
  await ready(page);
  const makerChip = page.locator('[data-hardware-filter="true"]');
  assert.match(await makerChip.innerText(), /Maker:\s*HP/);
  const filteredRows = page.locator(".device-list tbody tr");
  assert.equal(await filteredRows.count(), 1);
  assert.match(await filteredRows.first().innerText(), /endpoint:browser-a[\s\S]*HP EliteBook 840 G8/);
  // Removing the chip clears the hardware filter from the URL and shows the full fleet page.
  await makerChip.getByRole("link", { name: /Remove maker filter HP/ }).click();
  await page.waitForURL(/\/console\/devices$/);
  await ready(page);
  assert.equal(await page.locator('[data-hardware-filter="true"]').count(), 0);
  assert.equal(await page.locator(".device-list tbody tr").count(), 3);
  // A model filter URL shows the Model chip and matches the same normalized form.
  await page.goto(origin + "/console/devices?manufacturer=hp&model=elitebook+840+g8");
  await ready(page);
  assert.match(await page.locator('[data-hardware-filter="true"]').innerText(), /Model:\s*HP EliteBook 840 G8/);
  assert.equal(await page.locator(".device-list tbody tr").count(), 1);
  // An unmatched hardware filter still shows the removable chip and a clear link.
  await page.goto(origin + "/console/devices?manufacturer=acer");
  await ready(page);
  assert.match(await page.locator('[data-hardware-filter="true"]').innerText(), /Maker:\s*Acer/);
  await page.getByRole("heading", { name: "No matching devices" }).waitFor();
  await page.getByRole("link", { name: "Show all devices" }).waitFor();
  await page.goto(origin + "/console/insights");
  await ready(page);

  // Choosing a maker narrows the model list; comparing by model ranks Dell's lines.
  const models = page.getByLabel("Model", { exact: true });
  assert.equal(await models.isDisabled(), true);
  await page.getByLabel("Maker", { exact: true }).selectOption("dell");
  await page.waitForURL(/manufacturer=dell/);
  await models.locator("option", { hasText: "Latitude 5450" }).waitFor({ state: "attached" });
  await ready(page);
  const dellModels = await models.locator("option").allTextContents();
  assert.equal(dellModels[0], "All models");
  assert.ok(dellModels.includes("PowerEdge R760XA") && dellModels.includes("OptiPlex 7020"), dellModels.join());
  await page.getByRole("radio", { name: "Model", exact: true }).click();
  await page.waitForURL(/group_by=model/);
  await page.getByRole("heading", { name: "Breakdown by model" }).waitFor();
  await ready(page);
  assert.match(await cards(page).innerText(), /Most issues[\s\S]*Latitude 5450[\s\S]*Fewest issues[\s\S]*PowerEdge R760XA/);
  // The table pages at 10 rows; its footer counts every Dell model.
  await page.getByText(`${dellModels.length - 1} rows`, { exact: true }).first().waitFor();
  assert.equal(await cohortRows(page).count(), 11, "header plus the first page");

  // A model filter keeps only that line. The dataset has no manufacture years.
  await models.selectOption("latitude 5450");
  await page.waitForURL(/model=latitude\+5450|model=latitude%205450/);
  await page.getByText("Needs two ranked groups").first().waitFor();
  await ready(page);
  assert.equal(await cohortRows(page).count(), 2);
  const latitudeLink = cohortRows(page).filter({ hasText: "Latitude 5450" }).getByRole("link", { name: /^View \d+ devices?$/ });
  assert.match((await latitudeLink.getAttribute("href")) ?? "", /^\/console\/devices\?manufacturer=dell&model=latitude(\+|%20)5450$/);
  assert.deepEqual(await page.getByLabel("Year of manufacture").locator("option").allTextContents(), ["All years"]);
  assert.equal(await page.locator('[data-replacement-outlook="true"] [data-wear-gauge="battery_health"] [data-wear-median]').innerText(), "21 months");

  await page.goto(origin + "/console/insights?model=latitude+5450");
  await ready(page);
  await page.getByRole("heading", { name: "These filters are not valid" }).waitFor();

  // Device type and the previous-period baseline narrow the same report.
  // The monthly trend draws one line per shown group.
  await page.goto(origin + "/console/insights?class=laptop&baseline=previous");
  await ready(page);
  await page.getByText("More filters", { exact: true }).click();
  assert.equal(await page.locator("#insights-class").isVisible(), true);
  assert.equal(await page.locator("#insights-class").inputValue(), "laptop");
  // Devices cannot filter by device type, so a scoped row must not link to an
  // unscoped list whose count would include desktops and servers.
  await cohortRows(page).nth(1).waitFor();
  assert.equal(await cohortRows(page).getByRole("link", { name: /^View \d+ devices?$/ }).count(), 0);
  assert.equal(await page.locator("#insights-baseline").getAttribute("data-state"), "checked");
  const trendLines = await page.locator('[data-insights-trends="true"] path.recharts-line-curve').count();
  assert.ok(trendLines > 0, "monthly trend chart has no lines");
  // A typed component filter commits on Enter; this fleet lists no components.
  await page.locator("#insights-component-type").fill("storage");
  await page.locator("#insights-component-type").press("Enter");
  await page.waitForURL(/component_type=storage/);
  await ready(page);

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
  console.log("PASS hardware insights: banner + cards, maker ranking, failing hardware, causes, signals, replacement outlook, model filters, invalid filters, 320px layout");

} finally {
  await browser.close();
  await fixture.dispose();
}
