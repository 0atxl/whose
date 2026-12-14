// Optional browser checks for the standalone site. No running Whose instance required.
const assert = require("node:assert/strict");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const { chromium } = require("playwright");

async function check(browser) {
  const page = await browser.newPage();
  page.setDefaultTimeout(3500);
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("requestfailed", (r) => errors.push(r.url()));
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", {
      value: {
        writeText: async (text) => {
          window.copied = text;
        },
      },
    });
  });
  await page.goto(pathToFileURL(path.resolve(__dirname, "../site/index.html")).href);
  const route = page.locator("#route");
  const stroke = route.locator("path[stroke-dashoffset]");
  const snapshot = async (name) => {
    if (process.env.WHOSE_SCREENSHOTS)
      await page.screenshot({
        path: path.join(process.env.WHOSE_SCREENSHOTS, "landing-" + name + ".png"),
        fullPage: true,
      });
  };
  for (const [width, height] of [
    [1440, 900],
    [768, 1024],
    [320, 640],
    [390, 844],
  ]) {
    await page.setViewportSize({ width, height });
    const phone = width <= 760;
    await page.waitForFunction(
      (vertical) =>
        document.querySelector("#route").viewBox.baseVal.width === (vertical ? 440 : 1200),
      phone,
    );
    await page.evaluate(() => document.fonts.ready);
    for (const [port, branch, launcher] of [
      ["5173", "fix/checkout", "Claude Code"],
      ["3000", "main", "Codex"],
    ]) {
      await page.getByRole("button", { name: ":" + port, exact: true }).click();
      assert.equal(await page.locator(".ports [aria-pressed=true]").textContent(), ":" + port);
      assert.equal(await page.locator("h1 strong").textContent(), port);
      assert.equal(await page.locator("#branch").textContent(), "storefront / " + branch);
      assert((await route.textContent()).includes(launcher));
      assert.equal(await page.locator("#cleanup").textContent(), `whose kill :${port} --dry-run`);
      assert(
        await route.evaluate((svg) =>
          [...svg.querySelectorAll("text")].every(
            (t) => t.getBBox().x + t.getBBox().width <= svg.viewBox.baseVal.width,
          ),
        ),
        "selected port labels fit",
      );
      const preview = page.locator("picture img");
      await preview.scrollIntoViewIfNeeded();
      await preview.evaluate((img) => img.decode());
      assert(
        (await preview.evaluate((img) => img.currentSrc)).endsWith(
          (phone ? "phone-" : "desktop-") + port + ".png",
        ),
      );
    }
    const move = async (amount) => {
      await route.evaluate(async (figure, fraction) => {
        const rect = figure.getBoundingClientRect();
        window.scrollBy(0, rect.top + rect.height * fraction - innerHeight * 0.51);
        await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
      }, amount);
      return +(await stroke.getAttribute("stroke-dashoffset"));
    };
    const start = await move(-1);
    const half = await move(0.5);
    if (phone) {
      const tipY = await route.locator("g[transform] > g").evaluate((tip) => {
        const box = tip.getBoundingClientRect();
        return (box.top + box.height / 2) / innerHeight;
      });
      assert(Math.abs(tipY - 0.51) < 0.01, "leading dot stays near the center on mobile");
    }
    const end = await move(2);
    assert(start > half && half > end && end === 0, "line should draw as the page scrolls");
    assert(Math.abs((await move(0.5)) - half) < 2, "scrolling back should retrace the line");
    assert(
      await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
      "page fits",
    );
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.evaluate(() => scrollTo(0, 0));
    await page.waitForFunction(
      () =>
        document
          .querySelector("#route path[stroke-dashoffset]")
          .getAttribute("stroke-dashoffset") === "0",
    );
    if (width === 390 || width === 1440) await snapshot(width);
    await page.emulateMedia({ reducedMotion: "no-preference" });
    await page.waitForFunction(
      () =>
        +document
          .querySelector("#route path[stroke-dashoffset]")
          .getAttribute("stroke-dashoffset") > 0,
    );
  }
  await page.locator("header .cta").click();
  assert(page.url().endsWith("#install"));
  for (const summary of (await page.locator("details summary").all()).slice(1))
    await summary.click();
  for (const pre of await page.locator("pre").all()) {
    await pre.locator("button").click();
    assert.equal(await page.evaluate(() => window.copied), await pre.locator("code").textContent());
  }
  await page.evaluate(() => {
    navigator.clipboard.writeText = async () => {
      throw Error("denied");
    };
  });
  await page.locator("#install button").first().click();
  assert.equal(
    await page.evaluate(() => getSelection().toString()),
    "cargo install --git https://github.com/0atxl/whose --tag v0.1.0-beta.1 --locked",
  );
  assert.deepEqual(errors, []);
  console.log("Landing page checks passed.");
}
(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
  try {
    await check(browser);
  } finally {
    await browser.close();
  }
})();
