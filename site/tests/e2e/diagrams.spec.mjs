// The site's drawings (src/components/charts/Pin.astro and draw.js, and the flow in a scan report):
// within a drawing every ring is the same size and every arrow the same length, and no label runs
// out of its drawing or into another one.
import { test, expect } from "@playwright/test";

test.describe.configure({ mode: "parallel" });

// For each drawing on show: its ring sizes, the length of its straight arrows, and labels that
// leave it or overlap. Read from what is drawn, in the drawing's own units.
function measure(roots) {
  const straight = /^M(-?[\d.]+)[ ,](-?[\d.]+)(?:L(-?[\d.]+)[ ,](-?[\d.]+)|H(-?[\d.]+)|V(-?[\d.]+))/;
  return roots.filter((root) => root.checkVisibility()).map((root) => {
    const svgs = root.matches("svg") ? [root] : [...root.querySelectorAll("svg")].filter((s) => s.checkVisibility());
    const rings = new Set(), arrows = new Set(), bad = [];
    for (const svg of svgs) {
      for (const ring of svg.querySelectorAll(".pin-ring")) rings.add(Number(ring.getAttribute("r")));
      for (const wire of svg.querySelectorAll(".wire:not(.dashed)")) {
        const m = straight.exec(wire.getAttribute("d"));
        if (!m) continue; // a curve
        const [x, y] = [Number(m[1]), Number(m[2])], x2 = m[3] ?? m[5] ?? m[1], y2 = m[4] ?? m[6] ?? m[2];
        const length = Math.round(Math.hypot(x2 - x, y2 - y));
        if (length > 1) arrows.add(length);
      }
      const frame = svg.getBoundingClientRect(), labels = [...svg.querySelectorAll("text")].map((t) => ({ text: t.textContent, box: t.getBoundingClientRect() }));
      labels.forEach((l, i) => {
        if (l.box.left < frame.left - 2 || l.box.right > frame.right + 2 || l.box.bottom > frame.bottom + 3) bad.push(`"${l.text}" leaves its drawing`);
        for (const o of labels.slice(i + 1)) {
          const across = Math.min(l.box.right, o.box.right) - Math.max(l.box.left, o.box.left), down = Math.min(l.box.bottom, o.box.bottom) - Math.max(l.box.top, o.box.top);
          if (across > 1 && down > 4) bad.push(`"${l.text}" runs into "${o.text}"`);
        }
      });
    }
    return { name: root.closest("figure")?.getAttribute("aria-labelledby") ?? root.getAttribute("class"), rings: [...rings], arrows: [...arrows], bad };
  });
}

for (const [device, options] of [["desktop", { viewport: { width: 1440, height: 900 } }], ["phone", { viewport: { width: 390, height: 800 }, isMobile: true, hasTouch: true }], ["small phone", { viewport: { width: 320, height: 640 }, isMobile: true, hasTouch: true }]]) {
  test(`How it works on a ${device}: even rings and arrows, labels in place`, async ({ browser }) => {
    const page = await (await browser.newContext(options)).newPage();
    await page.goto("/docs/how-it-works/");
    await page.evaluate(() => document.fonts.ready);
    const drawings = await page.locator(".chart > svg, .chart > .hops").evaluateAll(measure);
    expect(drawings.map((d) => d.name).sort()).toEqual(["architecture-title", "flowpath-title", "lockverify-title", "pipeline-title", "trifecta-title"]);
    for (const d of drawings) {
      expect(d.bad, d.name).toEqual([]);
      if (d.name === "trifecta-title") continue; // circles, no path
      expect(d.rings, `${d.name}: rings of one size`).toHaveLength(1);
      expect(d.arrows, `${d.name}: arrows of one length`).toHaveLength(1);
    }
    await page.context().close();
  });
}

for (const [device, options, drawn] of [["desktop", { viewport: { width: 1440, height: 900 } }, 1], ["phone", { viewport: { width: 390, height: 800 }, isMobile: true, hasTouch: true }, 3]]) {
  test(`the toxic flow on a ${device}: a dot travels along it, except with reduced motion`, async ({ browser }) => {
    for (const reducedMotion of ["no-preference", "reduce"]) {
      const page = await (await browser.newContext({ ...options, reducedMotion })).newPage();
      await page.goto("/docs/how-it-works/");
      const figure = page.locator('figure[aria-labelledby="flowpath-title"]');
      // where each drawing's dot is at the middle of each third of the trip
      const places = await figure.locator("svg:visible").evaluateAll((svgs) => svgs.map((svg) => {
        const dot = svg.querySelector(".packet"), dur = parseFloat(dot.querySelector("animateMotion").getAttribute("dur"));
        svg.pauseAnimations();
        return [1, 3, 5].map((sixth) => { svg.setCurrentTime(dur * sixth / 6); return dot.checkVisibility() ? Math.round(dot.getBoundingClientRect().left) : null; });
      }));
      expect(places).toHaveLength(drawn);
      if (reducedMotion === "reduce") expect(places.flat().every((x) => x === null)).toBe(true);
      else for (const at of places) expect(new Set(at).size, `${at}`).toBeGreaterThan(1);
      await page.context().close();
    }
  });
}

for (const [device, options] of [["desktop", { viewport: { width: 1440, height: 900 } }], ["phone", { viewport: { width: 390, height: 800 }, isMobile: true, hasTouch: true }]]) {
  test(`a report's flow on a ${device}: even rings and arrows, names cut to fit`, async ({ browser }) => {
    const page = await (await browser.newContext(options)).newPage();
    await page.goto("/scan/");
    await page.getByRole("tab", { name: "Paste" }).click();
    await page.locator("#paste-kind").selectOption(".mcp.json");
    await page.locator("#paste-text").fill(JSON.stringify({ mcpServers: {
      fetch: { command: "uvx", args: ["mcp-server-fetch==2025.4.7"] },
      "a-file-server-with-a-rather-long-name": { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "/home/me"] },
      slack: { command: "npx", args: ["-y", "@modelcontextprotocol/server-slack@2025.4.25"] },
    } }));
    await page.locator("#paste-form button[type=submit]").click();
    await expect(page.locator("#result")).toBeVisible();
    const flows = await page.locator(".flow-graph").evaluateAll(measure);
    expect(flows.length).toBeGreaterThan(0);
    for (const f of flows) {
      expect(f.bad).toEqual([]);
      expect(f.rings).toHaveLength(1);
      expect(f.arrows).toHaveLength(1);
    }
    await page.context().close();
  });
}
