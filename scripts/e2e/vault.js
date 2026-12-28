// Changes the vault of an account by driving the web vault with a headless browser, so
// that the operator reads what a real client encrypted.
//
// Usage: node vault.js <httpsBaseUrl> <email> <password> <changes.json
//
// Takes a JSON array of changes, made in that order in one login:
//   {"collection": "<name>"}                 creates a collection in the account's only
//                                            organization, even if the name exists already
//   {"in": "<collection>", "name": "...", "username": "...", "password": "...",
//    "uri": "...", "notes": "...", "fields": [{"name", "value", "hidden"}]}
//                                            creates a login; without "in" it goes to the
//                                            personal vault
//   {"id": "<item>", "password": "..."}      changes the password of an item
// Prints the id of each changed collection or item, one per line. Stops at the first
// change that the server does not confirm as asked for.
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { chromium } = require("playwright");
const { login } = require("./login");

const [, , BASE, EMAIL, PASSWORD] = process.argv;
if (!BASE || !EMAIL || !PASSWORD) {
  console.error("usage: node vault.js <httpsBaseUrl> <email> <password> <changes.json");
  process.exit(1);
}

// Runs an action that saves something, and returns what the server says it saved.
async function saved(page, method, path, action) {
  const [response] = await Promise.all([
    page.waitForResponse(
      (r) => r.request().method() === method && path.test(new URL(r.url()).pathname),
    ),
    action(),
  ]);
  if (!response.ok()) {
    throw new Error(`${method} ${response.url()} answered ${response.status()}`);
  }
  return response.json();
}

async function choose(page, dialog, control, option) {
  await dialog.locator(`[formcontrolname="${control}"]`).click();
  await page.getByRole("option", { name: option, exact: true }).click();
}

async function add(page, kind) {
  await page.locator("#newItemDropdown").click();
  await page.getByRole("menuitem", { name: kind, exact: true }).click();
  return page.getByRole("dialog").last();
}

const save = (dialog) => dialog.getByRole("button", { name: "Save", exact: true }).click();

async function createCollection(page, name) {
  const dialog = await add(page, "Collection");
  await dialog.locator('input[formcontrolname="name"]').fill(name);
  const { id } = await saved(page, "POST", /^\/api\/organizations\/[^/]+\/collections$/, () =>
    save(dialog),
  );
  await page.getByRole("dialog").waitFor({ state: "detached" });
  return id;
}

async function createItem(page, organization, item) {
  const dialog = await add(page, "Login");
  await dialog.locator('input[formcontrolname="name"]').fill(item.name);
  if (item.in) {
    await choose(page, dialog, "organizationId", organization.name);
    await choose(page, dialog, "collectionIds", item.in);
    await page.keyboard.press("Escape");
  }
  await dialog.locator('input[formcontrolname="username"]').fill(item.username);
  await dialog.locator('input[formcontrolname="password"]').fill(item.password);
  if (item.uri) await dialog.locator('input[formcontrolname="uri"]').fill(item.uri);
  if (item.notes) await dialog.locator('textarea[formcontrolname="notes"]').fill(item.notes);
  for (const field of item.fields ?? []) {
    await dialog.getByRole("button", { name: "Add field" }).click();
    const fieldDialog = page.getByRole("dialog").last();
    if (field.hidden) await choose(page, fieldDialog, "type", "Hidden");
    await fieldDialog.locator('input[formcontrolname="label"]').fill(field.name);
    await fieldDialog.getByRole("button", { name: "Add", exact: true }).click();
    await dialog.locator('input[formcontrolname="value"]').last().fill(field.value);
  }
  const { id, ...result } = await saved(page, "POST", /^\/api\/ciphers(\/create)?$/, () =>
    save(dialog),
  );
  await closeSavedItem(page);

  // An item that ended up elsewhere could make a test of what the operator must not read
  // pass for the wrong reason.
  assert.equal(result.organizationId, item.in ? organization.id : null, `owner of ${item.name}`);
  assert.equal(result.collectionIds.length, item.in ? 1 : 0, `collections of ${item.name}`);
  if (item.fields) {
    const types = item.fields.map((field) => (field.hidden ? 1 : 0));
    assert.deepEqual(result.fields.map((field) => field.type), types, `fields of ${item.name}`);
  }
  return id;
}

async function changePassword(page, id, password) {
  await page.goto(`${BASE}/#/vault?itemId=${id}&action=edit`);
  const dialog = page.getByRole("dialog").last();
  await dialog.locator('input[formcontrolname="password"]').fill(password);
  await saved(page, "PUT", new RegExp(`^/api/ciphers/${id}$`), () => save(dialog));
  await closeSavedItem(page);
  return id;
}

// A saved item stays open for viewing, which the "Edit" button tells from the form.
async function closeSavedItem(page) {
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Edit", exact: true }).waitFor();
  await dialog.getByRole("button", { name: "Close", exact: true }).first().click();
  await dialog.waitFor({ state: "detached" });
}

(async () => {
  const changes = JSON.parse(readFileSync(0, "utf8"));
  const browser = await chromium.launch();
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    viewport: { width: 1400, height: 1400 },
  });
  context.setDefaultTimeout(15000);
  const page = await context.newPage();
  page.on("pageerror", (err) => console.error("PAGE ERROR:", err.message));

  const synced = page.waitForResponse((r) => new URL(r.url()).pathname === "/api/sync" && r.ok(), {
    timeout: 60000,
  });
  synced.catch(() => {});
  await login(page, BASE, EMAIL, PASSWORD);
  const { profile } = await (await synced).json();

  for (const change of changes) {
    let id;
    if (change.collection) id = await createCollection(page, change.collection);
    else if (change.id) id = await changePassword(page, change.id, change.password);
    else id = await createItem(page, profile.organizations[0], change);
    console.log(id);
  }
  await browser.close();
})().catch((err) => {
  console.error("vault change failed:", err.message);
  process.exit(1);
});
