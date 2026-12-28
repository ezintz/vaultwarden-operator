// Creates an organization in a Vaultwarden instance by driving the web
// vault's "New organization" form with a headless browser.
//
// Why: same constraint as register.js — creating an organization requires
// client-side crypto (the org symmetric key is generated locally and
// encrypted with the account's RSA public key), which only the web vault /
// official clients perform.
//
// Usage: node create-org.js <httpsBaseUrl> <email> <password> <orgName>
// Prints the id of the organization.
const { chromium } = require("playwright");
const { login } = require("./login");

const [, , BASE, EMAIL, PASSWORD, ORG_NAME] = process.argv;
if (!BASE || !EMAIL || !PASSWORD || !ORG_NAME) {
  console.error("usage: node create-org.js <httpsBaseUrl> <email> <password> <orgName>");
  process.exit(1);
}

(async () => {
  const browser = await chromium.launch();
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  page.on("pageerror", (err) => console.error("PAGE ERROR:", err.message));

  await login(page, BASE, EMAIL, PASSWORD);

  await page.goto(`${BASE}/#/create-organization`, { waitUntil: "networkidle" });
  await page.locator('input[formcontrolname="name"]').fill(ORG_NAME);
  await page.locator('input[formcontrolname="billingEmail"]').fill(EMAIL);
  await page.getByRole("button", { name: "Submit" }).click();

  // Success lands in the new organization's admin console vault.
  await page.waitForURL(/#\/organizations\/[0-9a-f-]{36}/, { timeout: 15000 });
  const [, id] = page.url().match(/#\/organizations\/([0-9a-f-]{36})/);
  await browser.close();

  console.log(id);
})().catch((err) => {
  console.error("create-org failed:", err.message);
  process.exit(1);
});
