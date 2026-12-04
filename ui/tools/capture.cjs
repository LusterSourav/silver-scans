// Capture the crimson scene in the poster pose for tools/fingerprint.py.
//   npm i -D playwright            (once)
//   npm run build && python3 -m http.server 5173 --bind 127.0.0.1 &
//   node tools/capture.cjs out.png [width=1672] [height=941] [waitMs=60000] [url=http://127.0.0.1:5173/]
// Then run python3 tools/fingerprint.py verify poster/crimson-circuit-veil.fingerprint.json out.png
//
// ?still freezes idle sway, parallax and the wire glow phase and settles the letters, so the pose is the same on every run.
// On a real GPU a few seconds are enough; the default wait is long because software rendering is slow.
const { chromium } = require("playwright");
(async () => {
  const [out = "crimson.png", W = "1672", H = "941", wait = "60000", url = "http://127.0.0.1:5173/"] = process.argv.slice(2);
  const browser = await chromium.launch({ args: ["--use-angle=swiftshader", "--enable-unsafe-swiftshader", "--ignore-gpu-blocklist", "--use-gl=angle"] });
  const page = await browser.newPage({ viewport: { width: +W, height: +H } });
  await page.goto(url + "?debug&still&" + Date.now());
  await page.waitForTimeout(+wait);
  await page.addStyleTag({ content: ".js-ui-top,.js-ui-bottom,.hint{visibility:hidden!important}" });   // the poster has no UI
  await page.waitForTimeout(3000);
  await page.screenshot({ path: out });
  console.log("saved", out);
  await browser.close();
})();
