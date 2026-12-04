// 화면 구성도용 캡처: 모든 화면을 쉽게·자세히로 찍고 누를 수 있는 링크 위치를 frames.json에 남긴다. 사용법은 build.py 맨 위.
// 모든 화면을 쉽게·자세히로 찍고, 화면마다 누를 수 있는 링크의 위치(href)를 모은다.
const { chromium } = require('playwright');
const fs = require('fs');
(async () => {
  const [base, email, pw, out] = process.argv.slice(2);
  const org = '/o/hanbit-shop';
  const b = await chromium.launch();
  const ctx = await b.newContext({ viewport: { width: 1366, height: 768 }, deviceScaleFactor: 1 });
  const p = await ctx.newPage();
  const errs = []; p.on('pageerror', e => errs.push(String(e)));
  const frames = [];
  async function grab(id, url, view, prep) {
    await p.goto(base + url); if (prep) await prep();
    await p.waitForTimeout(300);
    const info = await p.evaluate(() => {
      const H = document.documentElement.scrollHeight;
      const links = [...document.querySelectorAll('a[href],form[action],[data-ai],details>summary')].map(el => {
        const r = el.getBoundingClientRect();
        if (!r.width || !r.height) return null;
        const href = el.tagName === 'A' ? el.getAttribute('href') : el.tagName === 'FORM' ? 'FORM ' + el.getAttribute('action')
                   : el.hasAttribute('data-ai') ? 'AI' : 'DETAILS';
        return { href, text: (el.innerText || '').trim().replace(/\s+/g, ' ').slice(0, 40), x: r.left + scrollX, y: r.top + scrollY, w: r.width, h: r.height,
                 nav: !!el.closest('.side,.mtop,.tabbar,nav') };
      }).filter(Boolean);
      return { H, W: document.documentElement.scrollWidth, links, title: document.title };
    });
    await p.screenshot({ path: `${out}/${id}.png`, fullPage: true });
    frames.push({ id, url, view, ...info });
    console.log(id, info.W + 'x' + info.H, info.links.length);
  }
  await grab('login', '/login?next=/app', null);
  await p.fill('input[name=email]', email); await p.fill('input[name=password]', pw);
  await Promise.all([p.waitForNavigation(), p.click('button.pri')]);
  await grab('orgs', '/app', null);
  await grab('password', '/account/password', null);
  const alertsDir = fs.readdirSync(process.env.ADIR).filter(n => !n.startsWith('.')).sort();
  const name = alertsDir[alertsDir.length - 1]; // 가장 최근(공격 사건) 경보
  for (const view of ['simple', 'expert']) {
    await p.goto(`${base}/view/${view}?next=${org}`);
    const v = view[0];
    await grab(`board_${v}`, org, view);
    await grab(`board_${v}_open`, org, view, async () => {
      await p.click('[data-ai]'); await p.evaluate(() => { document.getElementById('bmore').open = true; });
    });
    await grab(`ops_${v}`, `${org}/ops`, view);
    await grab(`alerts_${v}`, `${org}/alerts`, view);
    await grab(`detail_${v}`, `${org}/alerts/${name}`, view);
    await grab(`report_${v}`, `${org}/alerts/${name}/report`, view);
    await grab(`members_${v}`, `${org}/members`, view);
    await grab(`audit_${v}`, `${org}/audit`, view);
    await grab(`settings_${v}`, `${org}/settings`, view);
    await p.evaluate(() => localStorage.clear());
  }
  fs.writeFileSync(`${out}/frames.json`, JSON.stringify({ alert: name, frames, errs }, null, 1));
  console.log('errors', errs);
  await b.close();
})();
