import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const origin = process.argv[2];
const browser = await chromium.launch({ executablePath: process.env.BROWSER_PATH, headless: true });
try {
  for (const role of ["viewer", "admin"]) {
    const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: role === "viewer" ? 375 : 1280, height: 900 } });
    const page = await context.newPage();
    page.setDefaultTimeout(10000);
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    assert.equal((await context.request.post(origin + "/__test/" + role)).status(), 204);
    await page.goto(origin + "/auth/login?return_to=%2Fconsole%2Fcomponents");
    const table = page.getByRole("table", { name: "Components" });
    await table.getByText("Fails across makers").waitFor();
    assert.match(await table.innerText(), /Not enough devices/);
    await page.getByLabel("Fails across makers").check();
    await page.getByRole("button", { name: "Filter", exact: true }).click();
    await table.getByText("ram", { exact: true }).waitFor({ state: "hidden" });
    await table.getByRole("button", { name: "drive", exact: true }).click();
    const panel = page.getByRole("dialog");
    await panel.getByRole("link", { name: "lab-one" }).waitFor();
    const history = panel.getByRole("table", { name: "Device history" });
    assert.match(await history.getByRole("row").filter({ hasText: "lab-one" }).innerText(), /device:a[\s\S]*Replaced or removed/);
    assert.match(await history.getByRole("row").filter({ hasText: "lab-two" }).innerText(), /device:b[\s\S]*Installed/);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    const price = panel.getByLabel("Manual unit price (INR)");
    if (role === "viewer") {
      assert.equal(await price.count(), 0);
    } else {
      await price.fill("12.50");
      await panel.getByRole("button", { name: "Save manual price" }).click();
      await panel.getByText(/12\.50 · Manual price/).waitFor();
      await panel.getByRole("button", { name: "Remove manual price" }).click();
      await panel.getByText("No current price for this market.").waitFor();
    }
    assert.deepEqual(errors, []);
    await context.close();
  }
  console.log("PASS viewer component detail on mobile and administrator manual pricing");
} finally {
  await browser.close();
}
