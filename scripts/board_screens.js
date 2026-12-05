// 팀 현황판(FR-42) 화면 확인(NFR-28): 1366×768(PC)·390×664(휴대폰, iPhone 13 화면 높이에서 브라우저 막대를 뺀 값)에서
// 스크롤 없이 종합 위험도 글자·첫 이유·'처리' 버튼이 보이는지, PC에서는 공격 흐름 첫 줄까지 보이는지 재고 화면을 찍는다.
//
//   python scripts/demo_service.py --out demo_service      # 찍힌 censerd001 비밀번호를 아래에
//   LOGSIGHT_DB=… LOGSIGHT_ORGS=… LOGSIGHT_ALERTS_DIR=… uvicorn app:app --port 8000
//   node scripts/board_screens.js http://127.0.0.1:8000 censerd001@hanbit.example '<비밀번호>' out_dir [/o/hanbit-shop]
//
// 관제 화면(/o/<조직>/ops)은 1366×768·1920×1080에서 스크롤 없이 한 장인지 본다.
// Playwright(Node)가 있어야 한다. 화면을 찍지 않고 위치만 보려면 out_dir 대신 -.
const { chromium, devices } = require('playwright');
(async () => {
  const [base, email, pw, out = '-', org = '/o/hanbit-shop'] = process.argv.slice(2);
  const b = await chromium.launch();
  let fail = 0;
  const sizes = [['pc', { viewport: { width: 1366, height: 768 }, deviceScaleFactor: 2 }, ['level', 'why', 'go', 'incident']],
                 ['phone', { ...devices['iPhone 13'] }, ['level', 'why', 'go']]];
  for (const scheme of ['light', 'dark']) for (const view of ['simple', 'expert']) for (const [name, opt, need] of sizes) {
    const ctx = await b.newContext({ ...opt, colorScheme: scheme });
    const p = await ctx.newPage();
    const errs = [];
    p.on('pageerror', e => errs.push(String(e)));
    await p.goto(`${base}/login?next=/app`);
    await p.fill('input[name=email]', email); await p.fill('input[name=password]', pw);
    await Promise.all([p.waitForNavigation(), p.click('button.pri')]);
    await p.goto(`${base}/view/${view}?next=${org}`);
    const r = await p.evaluate(need => {
      const q = s => { const e = document.querySelector(`[data-role=${s}]`); if (!e) return null; const r = e.getBoundingClientRect(); return r.bottom; };
      return { h: innerHeight, overflowX: document.documentElement.scrollWidth > innerWidth, pos: Object.fromEntries(need.map(s => [s, q(s)])) };
    }, need);
    const ok = !r.overflowX && !errs.length && need.every(s => r.pos[s] !== null && r.pos[s] <= r.h);
    if (!ok) fail++;
    console.log(`${ok ? '통과' : '실패'} ${name} ${scheme} ${view} 높이 ${r.h} ` + JSON.stringify(r.pos) + (r.overflowX ? ' 가로 넘침' : '') + (errs.length ? ' 오류 ' + errs : ''));
    if (out !== '-') {
      await p.screenshot({ path: `${out}/board_${name}_${scheme}_${view}.png` });
      if (view === 'expert') await p.screenshot({ path: `${out}/board_${name}_${scheme}_${view}_full.png`, fullPage: true });
    }
    await ctx.close();
  }
  // 관제 화면(FR-43): 1366×768·1920×1080에서 세로·가로 스크롤 없이 한 장
  for (const [w, h] of [[1366, 768], [1920, 1080]]) {
    const ctx = await b.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 2, colorScheme: 'dark' });
    const p = await ctx.newPage();
    const errs = [];
    p.on('pageerror', e => errs.push(String(e)));
    await p.goto(`${base}/login?next=${org}/ops`);
    await p.fill('input[name=email]', email); await p.fill('input[name=password]', pw);
    await Promise.all([p.waitForNavigation(), p.click('button.pri')]);
    await p.goto(`${base}${org}/ops`);
    const r = await p.evaluate(() => ({ sh: document.documentElement.scrollHeight, sw: document.documentElement.scrollWidth,
      roles: ['level', 'graph', 'radar', 'gauges', 'calendar', 'timeline', 'fixes', 'incidents'].filter(x => !document.querySelector(`[data-role=${x}]`)) }));
    const ok = r.sh <= h && r.sw <= w && !r.roles.length && !errs.length;
    if (!ok) fail++;
    console.log(`${ok ? '통과' : '실패'} 관제 ${w}×${h} 문서 ${r.sw}×${r.sh}` + (r.roles.length ? ' 빠진 칸 ' + r.roles : '') + (errs.length ? ' 오류 ' + errs : ''));
    if (out !== '-') await p.screenshot({ path: `${out}/ops_${w}x${h}.png` });
    await ctx.close();
  }
  await b.close();
  console.log(fail ? `실패 ${fail}개` : '모두 통과');
  process.exit(fail ? 1 : 0);
})();
