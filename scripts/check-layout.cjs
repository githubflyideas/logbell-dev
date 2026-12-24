// Offline responsive checks using Playwright and the actual embedded assets.
const fs = require('node:fs');
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
(async () => {
  const browser = await chromium.launch({executablePath: process.env.CHROMIUM_PATH});
  try {
    const page = await browser.newPage();
    const failures = [];
    page.setDefaultTimeout(4000);
    const dir = 'internal/web/static/';
    const types={html:'text/html',js:'text/javascript',css:'text/css',svg:'image/svg+xml'};
    // Serve the shipped files as the server would, so i18n.js loads its dictionary the normal way.
    await page.route('**/*',r=>{
      let name=new URL(r.request().url()).pathname.slice(1)||'index.html';
      const file=dir+name;
      return r.fulfill({contentType:types[name.split('.').pop()]||'text/plain',body:fs.existsSync(file)?fs.readFileSync(file):''});
    });
    await page.addInitScript(()=>{window.fetch=()=>new Promise(()=>{});});
    await page.goto('https://logbell.invalid/');
    const langs=await page.evaluate(()=>window.LB.LANGS);
    for(const lang of langs){
      await page.evaluate(l=>localStorage.setItem('logbell.lang.manual',l),lang);
      await page.goto('https://logbell.invalid/');
      // Measure the columns themselves, without the reserved scrollbar gutter.
      await page.addStyleTag({content:'*{scrollbar-gutter:auto!important}::-webkit-scrollbar{display:none}'});
      const rtl=['ar','ur'].includes(lang);
      assert.equal(await page.evaluate(()=>document.documentElement.dir),rtl?'rtl':'ltr',lang);
      for(const width of [320,375,640,768,1024,1200,1366,1440,1920,2560]){
        await page.setViewportSize({width,height:850});
        const errors=await page.evaluate(()=>{
          const issues=[];
          const rtl=document.documentElement.dir==='rtl', edge=el=>el.getBoundingClientRect()[rtl?'right':'left'];
          for(const hash of ['mon','history','rules','notify','system','archive','users','audit','backup']){
            history.replaceState(null,'','#'+hash);
            route();
            const main=document.querySelector('main.on');
            const rect=main.getBoundingClientRect();
            const clientW=document.documentElement.clientWidth;
            if(document.documentElement.scrollWidth>innerWidth+1)issues.push([hash,'overflow',document.documentElement.scrollWidth]);
            // Every page uses the whole window.
            if(Math.abs(rect.width-clientW)>1)issues.push([hash,'column not full width',rect.width,clientW]);
            if(Math.abs(rect.left-(clientW-rect.right))>1)issues.push([hash,'unequal margins',rect.left,clientW-rect.right]);
            // Header, sub-navigation and main content share the same left edge.
            const card=[...main.querySelectorAll('.card')].find(c=>c.getBoundingClientRect().width>0);
            const brand=document.querySelector('.brand');
            if(card&&brand&&Math.abs(edge(card)-edge(brand))>1)
              issues.push([hash,'header/main misaligned',edge(brand),edge(card)]);
            if(clientW>=1240){
              const nav=document.querySelector('#top').getBoundingClientRect();
              if(Math.abs(nav.left+nav.width/2-clientW/2)>1)issues.push([hash,'nav not centered',nav.left+nav.width/2,clientW/2]);
              const tagEl=document.querySelector('.tagline'); const tag=tagEl?tagEl.getBoundingClientRect():{width:0,left:0,right:0};
              const out=document.querySelector('.hdr-act').getBoundingClientRect();
              if(tag.width&&(rtl?tag.left<nav.right:tag.right>nav.left))issues.push([hash,'tagline overlaps nav',tag.left,tag.right,nav.left,nav.right]);
              if(rtl?out.right>nav.left:out.left<nav.right)issues.push([hash,'tools overlap nav',out.left,out.right,nav.left,nav.right]);
            }
            const sub=document.querySelector('#sub');
            const subLink=sub?[...sub.querySelectorAll('a')].find(a=>a.getBoundingClientRect().width>0):null;
            if(card&&subLink&&Math.abs(edge(card)-edge(subLink))>1)
              issues.push([hash,'subnav/main misaligned',edge(subLink),edge(card)]);
          }
          return issues;
        });
        if(errors.length)failures.push({lang,width,errors:errors.slice(0,4)});
      }
    }
    assert.deepEqual(failures,[],JSON.stringify(failures.slice(0,40)));
    await page.evaluate(()=>localStorage.setItem('logbell.lang.manual','ja'));
    await page.reload();
    await page.evaluate(()=>{history.replaceState(null,'','#backup');route();});
    const txt=await page.locator('#sys-bak').innerText();
    assert.ok(txt.includes('バックアップと復元'),txt);
    await page.click('[data-click=restore]');
    assert.match(await page.innerText('#rsMsg'),/先にバックアップ/);
    await page.setInputFiles('#rsFile',{name:'test.json',mimeType:'application/json',buffer:Buffer.from('{')});
    await page.click('[data-click=restore]');
    await page.click('.dlg .danger');
    await page.waitForFunction(()=>document.getElementById('rsMsg').textContent.includes('JSON'));
    assert.match(await page.innerText('#rsMsg'),/正しくありません/);
    console.log('Responsive layout and backup language checks passed');
  } finally {await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1});
