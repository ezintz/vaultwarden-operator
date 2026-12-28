const { dismissOnboarding } = require("./dismiss-onboarding");

// Logs in to the web vault and leaves the page on the vault.
async function login(page, base, email, password) {
  await page.goto(`${base}/#/login`, { waitUntil: "networkidle" });
  await page.getByLabel(/Email address/i).fill(email);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.waitForTimeout(1500);

  // Matched by id rather than accessible label text: the web vault's label
  // markup adds a "*" required marker inline, which changes the computed
  // accessible name (e.g. "Master password (required)" became "Master
  // password * (required)"), while this id has stayed stable.
  await page.locator("#masterPassword").fill(password);
  await page.getByRole("button", { name: "Log in" }).click();
  await page.waitForTimeout(2000);
  await dismissOnboarding(page);
}

module.exports = { login };
