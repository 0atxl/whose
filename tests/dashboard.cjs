// Optional browser suite. Run after cargo build with Playwright available to Node.
const assert = require("node:assert/strict");
const {spawn,execFileSync} = require("node:child_process");
const {once} = require("node:events");
const path = require("node:path");
const {readdirSync} = require("node:fs");
const {chromium} = require("playwright");

function sample() {
  function processRow(port, runtime, display_name, launcher, branch) {
    const active = port === 5173 || port === 3000;
    return {
      pid: port === 5173 ? 28412 : port + 13183, start_ticks: 1, runtime, display_name, launcher,
      cmdline: `${display_name.toLowerCase()} --port ${port}`, comm: "node", uptime: "42m 18s",
      uptime_secs: 2538, rss_bytes: 124000000, env: [], ancestry: ["bash", "node"], cwd: "/work/" + branch,
      listens: [{port, inode: port, protocol: "tcp", state:"LISTEN", uid:1000, local:`127.0.0.1:${port}`,
        owner_status:"known", exposure:"loopback", idle_status:active ? "active" : "no_clients",
        active_clients: port === 5173 ? 3 : Number(active), idle_ms: active ? 4500 : null,
        bytes_received:active ? 125 : null, bytes_sent:active ? 102 : null}],
      outbound: []
    };
  }
  const project = (repo, branch, processes) => ({
    repo, branch, processes, label: repo + " @ " + branch, worktree: "/work/" + branch
  });
  const vite = processRow(5173,"vite","Vite","Claude","fix/checkout");
  const server = processRow(8080,"node","server.js","Claude","fix/checkout");
  Object.assign(server.listens[0], {idle_ms:840000, active_clients:1, idle_status:"active"});
  const next = processRow(3000,"next","Next.js","Codex","main");
  const api = processRow(4000,"node","api.js","Codex","main");
  api.outbound = Array.from({length:135}, (_, i) => ({
    remote:`192.0.2.${i + 1}:443`, local:`127.0.0.1:${i+40000}`, state:"ESTABLISHED",
    protocol:"tcp", inode:200+i, uid:1000, rtt_ms:i, bytes_received:1000+i
  }));
  const astro = processRow(4321,"node","Astro","Codex","docs");
  const pg = processRow(5432,"db","PostgreSQL",null,"services");
  const redis = processRow(6379,"db","Redis",null,"services");
  pg.comm = "postgres";
  redis.comm = "redis-server";
  const session = {id:"20261211-123456-0123", command:["codex"], process_count:6, port_count:1,
    remote_count:7, leftover_port_count:1, exit_code:0, ended_at:new Date(Date.now()-1080000).toISOString()};
  return {
    projects:[project("storefront","fix/checkout",[vite,server]),project("storefront","main",[next,api]),
      project("docs","main",[astro]),{label:"(no project)",processes:[pg,redis]}],
    sweep:[{...astro.listens[0], pid:astro.pid, start_ticks:1, tier:"session", session_id:session.id}],
    sessions:[session], triage:[], warnings:[], socket_source:"sock_diag"
  };
}

const binary = process.env.WHOSE_BIN || "target/debug/whose";

// Exercise the real image routes, including any resolved Linux desktop icons.
async function checkArtwork(page) {
  const catalog = readdirSync(path.join(__dirname, "../src/web/icons"))
    .filter(name => /\.(svg|png)$/.test(name)).map(name => name.split(".")[0]);
  const missing = await page.evaluate(async names => {
    const {processIcon, sessionIcon, agentIcon} = await import("/model.js");
    const failures = [];
    for (const name of names) {
      const img = new Image();
      img.src = "/icons/" + name;
      try { await img.decode(); } catch { failures.push(name); }
    }
    for (const [app, id] of [["Claude Code", "claude"], ["Codex", "codex"], ["Aider", "aider"],
      ["Windsurf", "windsurf"], ["Gemini", "gemini"], ["Cursor", "cursor"],
      ["OpenCode", "opencode"], ["Antigravity", "antigravity"]]) {
      if (!agentIcon(app).includes("/icons/" + id + '"')) failures.push(app);
    }
    if (!sessionIcon({command:["/usr/bin/gemini-cli"]}).includes("/icons/gemini")) failures.push("session");
    for (const [comm, runtime, id] of [["code","service","vscode"], ["firefox","browser","firefox"],
      ["docker-proxy","container","docker"], ["mariadbd","db","mariadb"], ["python3.12","python","python"]]) {
      const markup = processIcon({name:comm, proc:{pid:1, comm, runtime}});
      if (!markup.includes("/icons/" + id + '"')) failures.push(comm);
    }
    for (const unsafe of ["__proto__", "constructor", "../private", '"><img src=x>']) {
      const proc = {pid:1234, comm:unsafe, runtime:unsafe};
      if ([agentIcon(unsafe), processIcon({proc, name:unsafe})].some(s => !s.includes("#ico-terminal") || s.includes("<img"))) {
        failures.push("fallback");
      }
    }
    return failures;
  }, catalog);
  assert.deepEqual(missing, []);
  console.log("Verified " + catalog.length + " app icons and unrecognized names.");
}

// Verify the real Rust-to-browser contract on an ephemeral socket we own.
// Do not snapshot unrelated local processes or interact with their endpoints.
async function live(browser, url, pid) {
  const page = await browser.newPage();
  const port = new URL(url).port;
  page.setDefaultTimeout(6500);
  await page.goto(url);
  await page.locator("#q").fill(":" + port);
  await page.locator(".row").filter({hasText:":" + port}).first().click();
  const details = page.locator("#details");
  assert.ok((await details.innerText()).includes(String(pid)), "server PID missing from live inspector");
  const preview = await details.locator('[data-copy*="--dry-run"]').getAttribute("data-copy");
  assert.equal(preview, `whose kill :${port} --dry-run`);
  const result = JSON.parse(execFileSync(binary, ["kill", ":" + port, "--dry-run", "--json"]));
  assert.ok(!result.executed && result.dry_run && result.pids.includes(pid));
  await page.close();
  console.log("Live dashboard and CLI preview passed.");
}

async function checkCounterGaps(page) {
  const result = await page.evaluate(async () => {
    const {recordRates} = await import("/model.js");
    const history = new Map();
    const listen = {protocol:"tcp", active_clients:1};
    function record(t, rx, tx, interrupted = false) {
      Object.assign(listen, {bytes_received:rx, bytes_sent:tx});
      recordRates(history, [{listen, key:"listener"}], t, interrupted);
      const point = history.get("listener")?.at(-1);
      return point ? [point.rx, point.tx] : null;
    }
    const samples = [
      record(0, 0, 0), record(500, 60, 5), record(1500, 0, 10),
      record(2500, 90, 30, true), record(7000, 180, 60), record(8000, 180, null)
    ];
    for (let i=9; i<80; i++) record(i*1000, i*40, i*30);
    const length = history.get("listener").length;
    listen.active_clients = 0;
    const cleared = record(80000, 0, 0);
    listen.active_clients = 1;
    return {samples, length, cleared, reconnected:record(81000, 3000, 4000)};
  });
  assert.deepEqual(result, {
    samples:[[null,null],[120,10],[null,5],[null,null],[null,null],[0,null]],
    length:61, cleared:null, reconnected:[null,null]
  });
}

async function run(browser, url) {
  const page = await browser.newPage({colorScheme:"dark", viewport:{width:1440,height:900}});
  page.setDefaultTimeout(4000);
  const errors = [];
  page.on("pageerror", err => errors.push(err.message));
  page.on("request", r => {
    if (!r.url().startsWith(url) || r.method() !== "GET") errors.push(r.url());
  });
  const data = sample();
  let failure = false, polls = 0;
  await page.route("**/api/overview", route => {
    polls++;
    const tcp = data.projects[0].processes[0].listens[0];
    tcp.bytes_received += polls * 780;
    tcp.bytes_sent += polls * 204;
    return route.fulfill(failure ? {status:503} : {json:data});
  });
  const capture = async name => {
    if (process.env.WHOSE_SCREENSHOTS) {
      await page.locator("img.app").evaluateAll(images => Promise.all(images.map(i => i.decode())));
      await page.screenshot({path:path.join(process.env.WHOSE_SCREENSHOTS, name + ".png")});
    }
  };
  const rows = page.locator(".row");
  const details = page.locator("#details");
  const input = page.locator("#q");
  const click = selector => page.locator(selector).click();
  await page.goto(url);
  await rows.first().waitFor();
  assert.equal(await rows.count(), 5);
  assert.match(await details.innerText(), /:5173/);
  const iconPaths = root => root.locator("img.app").evaluateAll(nodes => nodes.map(i => i.getAttribute("src")));
  assert.deepEqual(await iconPaths(rows.first()), ["/icons/vite", "/icons/claude"]);
  assert.deepEqual(await iconPaths(details), ["/icons/vite", "/icons/claude"]);
  assert.deepEqual(await iconPaths(page.locator("#launchers")), ["/icons/claude","/icons/codex"]);
  assert.deepEqual(await iconPaths(rows.nth(1)), ["/icons/node","/icons/claude"]);
  assert.deepEqual(await iconPaths(rows.nth(2)), ["/icons/next","/icons/codex"]);
  assert.deepEqual(await iconPaths(rows.nth(4)), ["/icons/astro","/icons/codex"]);
  await rows.first().focus();
  const start = polls;
  for (let i = 0; i < 3; i++) {
    await page.waitForResponse("**/api/overview");
  }
  assert.ok(polls >= start + 3);
  const chart = details.getByRole("slider", {name:"Traffic history"});
  await chart.waitFor();
  // Compare consecutive animation frames while the poll count is unchanged.
  const frames = async () => chart.evaluate(async canvas => {
    const images = new Set();
    const sample = canvas.getAttribute("aria-valuemax");
    for (let i=0; i<9; i++) {
      await new Promise(requestAnimationFrame);
      if (sample !== canvas.getAttribute("aria-valuemax")) break;
      images.add(canvas.toDataURL());
    }
    return images.size;
  });
  assert.ok(await frames() > 2, "expected continuous motion between samples");
  assert.ok(await rows.first().evaluate(el => el === document.activeElement));
  await rows.first().blur();
  await capture("ports-graphite");
  const box = await chart.boundingBox();
  await chart.hover({position:{x:box.width * .72, y:box.height / 2}});
  const caption = details.locator(".traffic h3 span");
  assert.match(await caption.innerText(), /^\d\d:\d\d:\d\d\.\d{3}$/);
  await chart.focus();
  await page.keyboard.press("ArrowLeft");
  const inspected = await chart.getAttribute("aria-valuetext");
  assert.match(inspected, /RX .+ B\/s, TX .+ B\/s/);
  data.projects[0].processes[0].uptime = "43m";
  await page.waitForResponse("**/api/overview");
  await details.getByText("43m").waitFor();
  assert.equal(await chart.getAttribute("aria-valuetext"), inspected);
  assert.ok(await chart.evaluate(el => document.activeElement === el));
  await capture("traffic-hover");
  await page.keyboard.press("Escape");
  assert.match(await caption.innerText(), /^Peak /);
  await page.mouse.move(10, 10);
  await page.emulateMedia({reducedMotion:"reduce"});
  await page.waitForResponse("**/api/overview");
  assert.equal(await frames(),1,"reduced motion should draw only when data changes");
  await page.emulateMedia({reducedMotion:"no-preference"});
  await click("#pause");
  assert.equal(await frames(),1,"paused traffic should stay still");
  await click("#pause");
  await page.locator("#status").filter({hasText:"Live"}).waitFor();
  await page.waitForResponse("**/api/overview");
  await page.selectOption("#theme", "light");
  await capture("ports-light");
  await page.locator(".group").last().click();
  assert.deepEqual(await iconPaths(rows.nth(5)), ["/icons/postgres"]);
  assert.deepEqual(await iconPaths(rows.nth(6)), ["/icons/redis"]);
  await capture("ports-services");
  await checkCounterGaps(page);
  await checkArtwork(page);
  await page.reload();
  await rows.first().waitFor();
  assert.equal(await page.locator("#theme").inputValue(),"light");
  await input.fill(":4321");
  assert.equal(await rows.count(),1);
  assert.match(await details.innerText(),/whose kill :4321 --dry-run/);
  assert.equal(await details.locator("a").getAttribute("href"),"http://127.0.0.1:4321");
  await capture("search-light");
  await page.selectOption("#theme","system");
  assert.equal(await input.inputValue(),":4321");
  await input.focus();
  await capture("search-graphite");
  await input.fill("impossible");
  assert.equal(await rows.count(),0);
  assert.equal(await details.locator("button, a").count(),0);
  await input.fill(":3000");
  assert.match(await details.innerText(),/:3000/);
  await input.fill(":5173");
  assert.doesNotMatch(await details.innerText(),/:3000/);
  await click("#clear");
  await page.locator(".group").first().click();
  assert.doesNotMatch(await details.innerText(),/:5173/);
  await page.locator(".group").first().click();
  await click('[data-agent="Codex"]');
  assert.equal(await rows.count(),3);
  await click("#clear");
  await click("#filter");
  await page.keyboard.press("Escape");
  assert.equal(await page.locator("#filters").isVisible(), false);
  await page.keyboard.press("/");
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("ArrowDown");
  assert.ok(await rows.nth(1).evaluate(el => el === document.activeElement));
  assert.match(await details.innerText(), /:8080/);
  await click("#nav-outbound");
  assert.equal(await chart.count(), 0);
  assert.equal(await rows.count(),135);
  assert.deepEqual(await iconPaths(rows.first()), ["/icons/node"]);
  await rows.last().click();
  assert.match(await details.innerText(),/192\.0\.2\.135:443/);
  const scroll = await page.locator("#list").evaluate(el => el.scrollTop);
  await page.waitForResponse("**/api/overview");
  assert.equal(await page.locator("#list").evaluate(el => el.scrollTop), scroll);
  const flows = data.projects[1].processes[1].outbound;
  flows.push({...flows[0], inode:0, state:"TIME_WAIT"});
  await page.locator("#count").getByText("135 of 136 flows").waitFor();
  await click("#filter");
  await page.locator("#timewait").check();
  assert.equal(await rows.count(),136);
  await click("#done");
  await click("#nav-sessions");
  assert.deepEqual(await iconPaths(rows.first()), ["/icons/codex"]);
  assert.deepEqual(await iconPaths(details), ["/icons/codex"]);
  assert.equal(await details.locator('[data-copy="whose sweep"]').count(),1);
  await click("#details .related");
  assert.match(await details.innerText(), /:4321/);
  await click("#nav-sweep");
  assert.deepEqual(await iconPaths(rows.first()), ["/icons/astro"]);
  assert.match(await details.innerText(), /Session ended/);
  await click("#nav-ports");
  for (const width of [1060,768,390]) {
    await page.setViewportSize({width,height:844});
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await capture(`ports-${width}`);
  }
  await rows.first().click();
  assert.ok(await page.locator("#inspector").evaluate(el => el.matches(":modal") && el.getBoundingClientRect().top < 40));
  await capture("mobile-inspector");
  await click("#close");
  assert.ok(await rows.first().evaluate(el => el === document.activeElement));
  await page.setViewportSize({width:1440,height:900});
  await input.fill(":5173");
  const target = data.projects[0].processes[0];
  target.start_ticks++;
  target.cmdline = '<img src=x onerror="alert(1)">';
  await details.locator(".empty").waitFor();
  assert.equal(await chart.count(), 0);
  assert.equal(await details.locator("button,a").count(), 0);
  await rows.first().click();
  assert.equal(await details.locator("img:not(.app),[onerror]").count(),0);
  assert.deepEqual(await iconPaths(details), ["/icons/vite","/icons/claude"]);
  assert.match(await details.innerText(), /<img src/);
  failure = true;
  await page.waitForSelector("#notice:visible");
  assert.equal(await details.locator("a, [data-copy*='--dry-run']").count(),0);
  failure = false;
  await click("#retry");
  await page.locator("#notice").waitFor({state:"hidden"});
  await click("#pause");
  assert.equal(await details.locator("a, [data-copy*='--dry-run']").count(),0);
  await click("#pause");
  data.triage.push({kind:"exposed",title:"1 listener on all interfaces",detail:"Port 3000",ports:[3000]});
  const listener = data.projects[1].processes[0].listens[0];
  Object.assign(listener, {local:"0.0.0.0:3000", exposure:"wildcard"});
  await click('[data-alert="exposed"]');
  assert.equal(await input.inputValue(),"");
  assert.equal(await rows.count(),1);
  assert.match(await details.innerText(),/:3000/);
  await click("#clear");
  const unknown = {pid:0, start_ticks:0, listens:[{...listener, port:1234, local:"127.0.0.1:1234",
    exposure:"loopback",owner_status:"other-uid",uid:1002}], outbound:[]};
  data.projects.push({label:"unknown (no /proc access) uid 1002",processes:[unknown]});
  await input.fill(":1234");
  await rows.first().click();
  assert.match(await details.innerText(),/other-uid/);
  assert.deepEqual(await iconPaths(details), []);
  assert.equal(await details.locator('use[href="#ico-lock"]').count(), 1);
  assert.equal(await details.locator("a,[data-copy*='kill']").count(),0);
  const tcp = target.listens[0];
  target.listens.push({...tcp, inode:74123, protocol:"udp"});
  await input.fill(":5173");
  await rows.nth(1).waitFor();
  await rows.first().click();
  assert.match(await details.innerText(), /Shared port/);
  assert.equal(await details.locator("[data-copy*='kill']").count(),0);
  assert.deepEqual(errors, []);
  console.log("Dashboard browser checks passed.");
}

(async () => {
  const child = spawn(binary, ["serve","--port","0"], {
    env: {...process.env, WHOSE_STATE_DIR:path.join(require("node:os").tmpdir(), "whose-browser-" + process.pid)}
  });
  let browser;
  try {
    const [line] = await once(child.stderr,"data");
    const url = line.toString().match(/http:\/\/127\.0\.0\.1:\d+/)[0];
    browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    if (process.platform === "linux") await live(browser, url, child.pid);
    await run(browser,url);
  } finally {
    child.kill("SIGINT");
    await browser?.close();
  }
})().catch(e => {console.error(e);process.exitCode = 1;});
