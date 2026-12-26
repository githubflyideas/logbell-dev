const LBF=(k,...a)=>LB.f(k,...a);
const $=id=>document.getElementById(id);
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
// Times always display as 2026-12-09 23:28:37 (local timezone); they do not turn into 12/9/2026-style forms with the browser language.
// Between right-to-left words the browser would turn 2026-12-25 into 25-12-2026, so there a time is marked as one left-to-right piece.
const ltr=s=>document.documentElement.dir==='rtl'?'\u2066'+s+'\u2069':s;
const p2=n=>String(n).padStart(2,'0'),t=s=>{const d=new Date(s);return isNaN(d)||d.getFullYear()<2000?'-':ltr(`${d.getFullYear()}-${p2(d.getMonth()+1)}-${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`)};
// Log levels display in Chinese (the Huawei documentation terms), with the original syslog name on hover; "critical" is not called "alert", to avoid confusion with this product alerts.
const LVN={emerg:'Emergency',alert:'Alert',crit:'Critical',error:'Error',warning:'Warning',notice:'Notice',info:'Info',debug:'Debug'};
const lv=l=>`<span class="lv lv-${esc(l)}" title="${esc(l)}">${esc(LVN[l]||l)}</span>`;
// Recoveries, configuration operations and events not yet confirmed on real devices show as the lightest level, in a paler colour;
// the device's own level stays in the tooltip and the details, and rules still see it.
const LIGHTWHY={recovery:'Recovery log',config:'Configuration operation',unverified:'Event not yet verified on real devices'};
const lvm=m=>m.light?`<span class="lv lv-light" title="${esc(LBF('{1}; device level: {2}',LB.tr(LIGHTWHY[m.light]||m.light),LB.tr(LVN[m.level]||m.level)))}">Minor</span>`:lv(m.level);
let ME={},CSRF='';
const alertHost=(v,cls)=>cls===undefined?esc(v||''):('<span class="hint">'+esc(v||'')+'</span>');
const ago=s=>{const d=new Date(s),n=(Date.now()-d)/1000;if(isNaN(d))return '-';if(n<60)return LB.tr('just now');if(n<3600)return LBF('{1} min ago',Math.floor(n/60));if(n<86400)return LBF('{1} h ago',Math.floor(n/3600));return LBF('{1} d ago',Math.floor(n/86400))};
function logHost(m){const h=m.host||m.source;return esc(h)+(m.host&&m.source&&m.source!==m.host?' <span class="hint">'+esc(m.source)+'</span>':'')}
async function call(method,u,body,rev,signal){const o={method,headers:{},signal};if(method!=='GET'){o.headers['X-CSRF-Token']=CSRF;o.headers['Content-Type']='application/json';o.body=JSON.stringify(body)}
 if(rev)o.headers['If-Match']=rev;
 let r;try{r=await fetch(u,o)}catch(e){if(e.name==='AbortError')throw e;offline(true);throw Object.assign(new Error(LB.tr('Logbell cannot be reached')),{offline:true})}
 offline(false);if(r.status===401){location.href='/login.html';throw new Error('Not signed in')}
 const d=await r.json();if(!r.ok)throw Object.assign(new Error(d.error&&d.error.message||r.status),{status:r.status});return{d,rev:r.headers.get('ETag')}}
// A page on a wall screen must not go on showing old numbers as if all was well.
let SEEN=new Date();
function offline(lost){const b=$('offline');if(!lost){SEEN=new Date();b.hidden=true;return}
 b.textContent=LBF('Logbell cannot be reached. This page shows the state of {1} and will go on by itself.',t(SEEN));b.hidden=false}
// The bar says it for everything that runs by itself; what a person clicked still answers with its own message.
addEventListener('unhandledrejection',e=>{if(e.reason&&e.reason.offline)e.preventDefault()});
const api=async(method,u,body)=>(await call(method,u,body)).d;
const get=u=>api('GET',u);
// Rules and channels are saved as a whole list, so a change is always made to the list as it is on the server
// right now, never to a copy this page read earlier or has not read at all. change() returns the new list or
// throws to refuse; when someone else saves in between, it runs again on their version.
async function editList(u,change){for(let n=1;;n++){const{d,rev}=await call('GET',u),next=change(d);
 try{return(await call('PUT',u,next,rev)).d}catch(e){if(e.status!==412||n>4)throw e}}}
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const sevOf={emerg:0,alert:1,crit:2,error:3,warning:4,notice:5,info:6,debug:7};
// Rule-hit badge on a log row: which rule matched and whether that hit was pushed.
// Every server string goes through esc(); the label itself is picked from a fixed table.
const PS={pushed:['Pushed','ps-push'],queued:['Queued for digest','ps-shd'],shadow:['Shadow','ps-shd'],no_channel:['No channel','ps-warn'],
 muted:['Muted, not pushed','ps-sup'],acked:['Acknowledged, not pushed','ps-sup'],cooldown:['Cooling down, not pushed','ps-sup'],
 threshold:['Below threshold','ps-sup'],suppressed:['Suppressed, not pushed','ps-sup'],absent_reset:['Absence timer reset','ps-sup']};
function pushBadge(x){if(!x)return '';
 const[lbl,cls]=PS[x.push_status]||['Matched','ps-shd'],idx=x.index?' #'+x.index:'';
 const tip=esc((x.index?LBF('Rule #{1}',x.index)+' ':'')+LB.tr(x.rule||'')+(x.push_detail?': '+x.push_detail:''));
 return `<span class="ps ${cls}" title="${tip}">${lbl}<span translate="no">${esc(idx)}</span></span>`}
const rowBadges=m=>(m.matches&&m.matches.length)?m.matches.map(pushBadge).join(''):'';
// Highlight matched keywords in the raw log text. Matches are found on the plain text
// first and each piece is escaped separately, so log content can never inject markup.
function hlText(raw,kws){const text=String(raw??'');
 const clean=[...new Set((kws||[]).map(k=>String(k||'').trim()).filter(Boolean))].sort((a,b)=>b.length-a.length);
 if(!clean.length)return esc(text);
 const re=new RegExp('('+clean.map(k=>k.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')).join('|')+')','gi');
 let out='',last=0,m;
 while((m=re.exec(text))!==null){if(m.index>last)out+=esc(text.slice(last,m.index));
  out+='<mark class="kw-hl">'+esc(m[0])+'</mark>';last=m.index+m[0].length;if(!m[0].length)re.lastIndex++}
 if(last<text.length)out+=esc(text.slice(last));
 return out}
// Match detail box in the expanded log: rule index, name, mode, push outcome, keywords.
// One-line answer in the log detail: was this alert sent, and to which channel?
function channelSummaryHtml(matches){
 if(!matches||!matches.length)return '<span class="ps ps-sup">No notification channel (no rule matched, not sent)</span>';
 const pushed=matches.filter(x=>x.push_status==='pushed'||x.push_status==='queued');
 if(pushed.length)return '<span class="ps ps-push">'+esc(pushed.map(x=>x.push_detail||'Pushed').join('; '))+'</span>';
 if(matches.find(x=>x.push_status==='no_channel'))return '<span class="ps ps-warn">No notification channel (none enabled, console only, not sent)</span>';
 if(matches.every(x=>x.push_status==='shadow'))return '<span class="ps ps-shd">Shadow mode (no notification sent)</span>';
 const det=matches.map(x=>x.push_detail||(PS[x.push_status]?PS[x.push_status][0]:'')).filter(Boolean).join('; ');
 return '<span class="ps ps-sup">'+LB.tr('Not sent')+(det?' ('+esc(det)+')':'')+'</span>'}
const MODE_SHORT={on:'Enabled',shadow:'Shadow',drop:'Drop',off:'Disabled'};
const MODE_LBL={on:'Enabled (alerting)',shadow:'Shadow mode (record only)',drop:'Drop directly (skip storage & alerts)',off:'Disabled'};
const ruleModeOf=x=>!x.enabled?'off':(x.mode==='shadow'||x.mode==='drop'?x.mode:'on');
const matchModeOf=x=>x.disabled?'off':x.mode==='shadow'?'shadow':x.mode==='drop'?'drop':'on';
function matchFieldsHtml(matches){
 if(!Array.isArray(matches))return '<span class="hint">Checking…</span>';
 const on=matches.filter(x=>!x.disabled);
 if(!on.length)return matches.length?'No (matched only by disabled rules)':'No';
 return LBF('Yes ({1} rules)',on.length)}
function matchIdsHtml(matches){
 if(!Array.isArray(matches))return '<span class="hint">Checking…</span>';
 if(!matches.length)return '-';
 return matches.map(x=>'#'+esc(x.index||'?')).join(', ')}
function matchModesHtml(matches){
 if(!Array.isArray(matches))return '<span class="hint">Checking…</span>';
 if(!matches.length)return '-';
 return [...new Set(matches.map(x=>MODE_LBL[matchModeOf(x)]))].map(esc).join(', ')}
function matchBoxHtml(matches){
 if(!matches||!matches.length)return '<div class="hint">No enabled alert rule matched</div>';
 return matches.map(x=>{
  const modeTag=x.mode==='shadow'?'<span class="tag">Shadow mode</span>':x.mode==='drop'?'<span class="tag">Drop</span>':'';
  const kws=(x.keywords&&x.keywords.length)?' '+LB.tr('Keywords:')+' '+x.keywords.map(k=>'<mark class="kw-hl">'+esc(k)+'</mark>').join(' '):'';
  const det=x.push_detail?`<span class="hint">· ${esc(x.push_detail)}</span>`:'';
  return `<div class="lmatch-item"><span class="rule-idx">#${esc(x.index||'?')}</span><b>${esc(x.rule)}</b>${modeTag}${pushBadge(x)}${kws}${det}</div>`}).join('')}
function row(m){HLOGS.set(m.id,m);return `<tr class="hrow${m.light?' light':''}" id="hr${m.id}" data-click="toggleHistLog" data-arg="${m.id}"><td class="nw">${t(m.received)}</td><td class="main">${logHost(m)}</td><td>${lvm(m)}</td><td>${esc([m.module,m.mnemonic].filter(Boolean).join(' / '))}</td><td class="raw">${rowBadges(m)}<span translate="no">${esc(m.message)}</span></td></tr>`}
function match(m){const q=$('q').value.toLowerCase(),h=$('host').value,rl=$('log_rule').value;
 return (m.light?7:m.severity)<=+$('sev').value&&(!h||m.host===h||m.source===h)&&(!q||m.raw.toLowerCase().includes(q))&&(!rl||(m.matches||[]).some(x=>x.rule===rl))}
// ---------- Live page: status overview, alert cards, log stream ----------
const MAXROWS=400;let LID=0,LOGS=new Map(),HLOGS=new Map(),BUF=0,INQ=[],RAF=0,HEALTH={status:'',checks:[],at:0},AFILTER='new',ASEL=new Set(),ASHOW=[];
const ICON={
 ok:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>',
 warn:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 8.5v4.5M12 16.7h.01"/><path d="M10.3 3.9 2.4 18a2 2 0 0 0 1.7 3h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/></svg>',
 idle:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/></svg>'};
// Log times in the stream show only hh:mm:ss, with the date added when not today; the full time is in the title and details.
const tt=s=>{const d=new Date(s);if(isNaN(d))return '-';const n=new Date();return d.toDateString()===n.toDateString()?`${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`:ltr(`${p2(d.getMonth()+1)}-${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}`)};
// Alert raw text often carries a <189>Dec 10 15:10:16-style header, which is noise on the card, so strip it; opening the alert still shows the full raw text.
const cleanLine=s=>String(s||'').replace(/(^|: )<\d+>\s*(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d\s+)?/gm,'$1').replace(/^[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d\s+/gm,'');
// Lines that say the same differ in numbers, addresses and port names only.
const logKind=m=>(m.module||'')+'/'+(m.mnemonic||'')+'/'+String(m.message).replace(/\S*\d\S*/g,'#');
// In the log stream, what one device keeps saying is one row, so that the other devices stay in sight: the newest line and how often.
// ROWS holds what each row stands for, the oldest row first; of the earlier lines the newest are kept.
const ROWS=new Map(),KEPT=50;
function foldIn(m){const k=$('fold').checked?(m.host||m.source)+'\x00'+m.level+'\x00'+logKind(m):m.id,g=ROWS.get(k)||{older:[],n:0},was=g.m;
 ROWS.delete(k);ROWS.set(k,g); // to the end: it is the newest now
 if(was){g.older.unshift(was);g.older.length=Math.min(g.older.length,KEPT);LOGS.delete(was.id)}
 g.m=m;g.n++;return{g,was}}
function trimRows(){for(const[k,g]of ROWS){if(ROWS.size<=MAXROWS)break;ROWS.delete(k);LOGS.delete(g.m.id);g.gone=true;const r=$('lr'+g.m.id);if(r)r.remove()}}
function lrow(m,fresh,g){LOGS.set(m.id,m);
 const often=g&&g.n>1?`<button type="button" class="agrp" data-click="logRepeats" data-arg="${m.id}" aria-expanded="false" aria-label="${esc(LBF('Details {1}',g.n))}" translate="no">×${g.n} ▾</button>`:'';
 return `<div class="lrow${fresh?' new':''}${m.light?' light':''}" tabindex="0" id="lr${m.id}" data-click="logRow" data-arg="${m.id}"><span class="t" title="${t(m.received)}">${tt(m.received)}</span><span class="h" translate="no">${logHost(m)}</span><span class="l">${lvm(m)}</span><span class="m" title="${esc([m.module,m.mnemonic].filter(Boolean).join(' / '))}">${esc([m.module,m.mnemonic].filter(Boolean).join(' / '))}</span><span class="x">${often}${rowBadges(m)}<span translate="no">${esc(m.message)}</span></span></div>`}
// The earlier lines of a row, opened below it.
const markRepeats=(b,open)=>{b.setAttribute('aria-expanded',open);b.textContent=b.textContent.slice(0,-1)+(open?'▴':'▾')};
function closeRepeats(){for(const e of $('logs').querySelectorAll('.lrep'))e.remove();for(const b of $('logs').querySelectorAll('.agrp[aria-expanded=true]'))markRepeats(b,false)}
function logRepeats(id){const was=!!$('logs').querySelector('.lrep[data-of="'+id+'"]'),g=[...ROWS.values()].find(g=>g.m.id===id);closeRepeats();
 const r=$('lr'+id);if(!was&&r&&g){const at=r.classList.contains('open')?r.nextElementSibling:r;
  at.insertAdjacentHTML('afterend',`<div class="lrep" data-of="${id}">${g.older.map(m=>lrow(m)).join('')}</div>`);markRepeats(r.querySelector('.agrp'),true)}
 updateHold()}
function logDetail(m,prefix='ld'){const mod=[m.module,m.mnemonic].filter(Boolean).join(' / ')||'-';
 const f=(k,v)=>`<div><dt>${k}</dt><dd>${v}</dd></div>`;
 const kws=(m.matches||[]).flatMap(x=>x.keywords||[]);
 // Stored logs carry their matches; live-streamed ones do not, so those ask the rule tester on expand.
 const mhtml=Array.isArray(m.matches)?matchBoxHtml(m.matches):'<div class="hint">Checking the matching alert rules…</div>';
 const chtml=Array.isArray(m.matches)?channelSummaryHtml(m.matches):'<span class="hint">Checking…</span>';
 return `<div class="ldet" id="${prefix}${m.id}"><dl>${f('Received at',t(m.received))}${f('Device time',t(m.time))}${f('Devices',logHost(m))}${f('Source address',esc(m.source)+' · '+esc(m.input))}${f('Vendor',esc(m.vendor||'-'))}${f('Module / Mnemonic',esc(mod))}${f('Level',lv(m.level)+(m.light?' <span class="hint">'+LB.tr('Shown as minor:')+' '+esc(LB.tr(LIGHTWHY[m.light]||m.light))+'</span>':''))}${f('Parsing',m.known?'Recognized':'Unrecognized')}<div><dt>Notifications</dt><dd id="${prefix}ch${m.id}">${chtml}</dd></div><div><dt>Rule matched</dt><dd id="${prefix}hit${m.id}">${matchFieldsHtml(m.matches)}</dd></div><div><dt>Matched rule ID</dt><dd id="${prefix}rid${m.id}">${matchIdsHtml(m.matches)}</dd></div><div><dt>Rule run mode</dt><dd id="${prefix}rmode${m.id}">${matchModesHtml(m.matches)}</dd></div></dl>
 <div class="lmatch-box" id="${prefix}mb${m.id}">${mhtml}</div>
 <pre id="${prefix}pre${m.id}">${hlText(m.raw,kws)}</pre><div class="acts"><button data-click="copyRaw" data-arg="${m.id}">Copy raw line</button><button data-click="filterHost" data-arg="${esc(m.host||m.source)}">Only this device</button><button data-click="tryRaw" data-arg="${m.id}">Try this log against rules</button>${ME.role==='viewer'?'':`<button data-click="ruleFromLog" data-arg="${m.id}">Create rule from this log</button>`}</div></div>`}
function toggleLog(id){const r=$('lr'+id);if(!r||!LOGS.has(id))return; // do nothing if the list just refreshed and this row is no longer in memory
 const was=r.classList.contains('open');
 document.querySelectorAll('#logs .lrow.open').forEach(e=>{e.classList.remove('open','sel');const n=e.nextElementSibling;if(n&&n.classList.contains('ldet'))n.remove()});
 if(!was){const m=LOGS.get(id);r.classList.add('open','sel');r.insertAdjacentHTML('afterend',logDetail(m,'ld'));enrichLogMatch(m,'ld')}
 updateHold()}
async function enrichLogMatch(m,prefix){if(!m||Array.isArray(m.matches))return;
 try{const d=await send('POST','/api/v1/rules/test',{line:m.raw,source:m.source||'',host:m.host||''});m.matches=d.matches||[];
  const box=$(prefix+'mb'+m.id),pre=$(prefix+'pre'+m.id),ch=$(prefix+'ch'+m.id);
  if(box)box.innerHTML=matchBoxHtml(m.matches);
  if(ch)ch.innerHTML=channelSummaryHtml(m.matches);
  const hit=$(prefix+'hit'+m.id),rid=$(prefix+'rid'+m.id),rm=$(prefix+'rmode'+m.id);
  if(hit)hit.innerHTML=matchFieldsHtml(m.matches);
  if(rid)rid.innerHTML=matchIdsHtml(m.matches);
  if(rm)rm.innerHTML=matchModesHtml(m.matches);
  if(pre&&m.matches.length)pre.innerHTML=hlText(m.raw,m.matches.flatMap(x=>x.keywords||[]));
 }catch(e){const box=$(prefix+'mb'+m.id),ch=$(prefix+'ch'+m.id);
  if(box)box.innerHTML='<div class="hint">'+LB.tr('Rule check failed:')+' '+esc(e.message||e)+' <button data-click="retryMatch" data-arg="'+prefix+':'+m.id+'">Retry</button></div>';
  if(ch)ch.innerHTML='<span class="hint">Check failed</span>';
  for(const k of['hit','rid','rmode']){const el=$(prefix+k+m.id);if(el)el.innerHTML='<span class="hint">Check failed</span>'}}}
function retryMatch(arg){const[prefix,id]=String(arg).split(':');const m=LOGS.get(+id)||HLOGS.get(+id);if(m){delete m.matches;enrichLogMatch(m,prefix)}}
function toggleHistLog(id){const r=$('hr'+id);if(!r||!HLOGS.has(id))return;
 const next=r.nextElementSibling;
 if(next&&next.classList.contains('hdet-row')){next.remove();return}
 document.querySelectorAll('#hTbl tr.hdet-row').forEach(e=>e.remove());
 const m=HLOGS.get(id);LOGS.set(m.id,m);
 r.insertAdjacentHTML('afterend',`<tr class="hdet-row"><td colspan="5">${logDetail(m,'hd')}</td></tr>`);
 enrichLogMatch(m,'hd')}
function copyRaw(id){const m=LOGS.get(id);if(m&&navigator.clipboard)navigator.clipboard.writeText(m.raw).then(()=>toast('Copied'),()=>toast('Copy failed','bad'))}
function tryRaw(id){const m=LOGS.get(id);if(!m)return;location.hash='#mon';$('tline').value=m.raw;tryLine();$('tline').scrollIntoView({block:'center'})}
function clearLogFilter(){$('q').value='';$('host').value='';$('sev').value='7';$('log_rule').value='';loadLogs()}
// When the reader has scrolled down, expanded an entry, or paused, new logs no longer insert at the top and push content away; they only count up, and are filled in on returning to the top or clicking "back to latest".
const held=()=>{const s=$('logs');return !$('follow').checked||s.scrollTop>6||!!s.querySelector('.lrow.open,.lrep')};
function updateHold(){const b=$('pausebar'),paused=!$('follow').checked,open=!!$('logs').querySelector('.lrow.open,.lrep'),scrolled=$('logs').scrollTop>6;
 if(!(paused||open||scrolled)){b.classList.remove('on');if(BUF||GAP)loadLogs();return}
 b.classList.add('on');
 $('pauseTxt').innerHTML='<span>'+(paused?'Paused':open?'A log is expanded':'Browsing older logs')+'</span> · '+(BUF?'<b>'+BUF+'</b> <span>new logs</span>':'<span>new logs are held back</span>')}
function logTop(){const s=$('logs');s.querySelectorAll('.lrow.open').forEach(e=>toggleLog(+e.id.slice(2)));$('follow').checked=true;s.scrollTop=0;BUF=0;loadLogs()}
// Only the latest search may draw: an earlier one that takes longer would otherwise replace it.
let LOGS_SEQ=0,LOGS_TIMER=0;
function searchLogs(){clearTimeout(LOGS_TIMER);LOGS_TIMER=setTimeout(loadLogs,250)}
async function loadLogs(){clearTimeout(LOGS_TIMER);const seq=++LOGS_SEQ,p=new URLSearchParams({q:$('q').value,host:$('host').value,max_severity:$('sev').value,rule:$('log_rule').value});BUF=0;GAP=false;
 if($('fold').checked)p.set('limit','1000'); // enough lines that a device repeating itself does not use up the list
 const got=await get('/api/v1/logs?'+p);if(seq!==LOGS_SEQ)return;
 LOGS=new Map();ROWS.clear();BUF=0;
 for(let i=got.length-1;i>=0;i--)foldIn(got[i]);
 trimRows();
 $('logs').innerHTML=[...ROWS.values()].reverse().map(g=>lrow(g.m,false,g)).join('')||`<div class="lempty">${$('q').value||$('host').value||$('sev').value!=='7'||$('log_rule').value?'No logs match':'No logs yet'}</div>`;
 $('logs').scrollTop=0;updateHold()}
function flushLogs(){RAF=0;const batch=INQ.splice(0),box=$('logs');if(!batch.length)return;
 const e=box.querySelector('.lempty');if(e)e.remove();
 if(box.querySelector('.lrep'))closeRepeats();
 const touched=new Set();
 for(const m of batch){const{g,was}=foldIn(m),r=was&&$('lr'+was.id);if(r)r.remove();touched.delete(g);touched.add(g)}
 trimRows();
 box.insertAdjacentHTML('afterbegin',[...touched].reverse().filter(g=>!g.gone).map(g=>lrow(g.m,batch.length<10,g)).join(''))}
const alertSelKey=x=>x.rule+'\x00'+x.key+'\x00'+x.time;
const canAckAlert=x=>ME.role!=='viewer'&&isLive(x)&&!x.acked_by;
// Permanent ack ("never send this kind again") gets its own wording wherever the ack tag shows.
const ackTag=x=>x.acked_by?'<span class="tag">'+esc(LBF(x.ack_permanent?'Acknowledged (this type muted): {1}':'Acknowledged by {1}',x.acked_by))+(x.ack_comment?' ('+esc(x.ack_comment)+')':'')+'</span>':(x.ack_permanent?'<span class="tag">Never send this kind again</span>':'');
// One row for what one rule keeps saying about one device, so that the other devices stay in sight. Its ports or objects and every time are behind the count.
const alertGroupKey=x=>x.rule+'\x00'+(x.host||x.addr||x.key),AOPEN=new Set();let AGROUPS=new Map(); // without a device name the address tells devices apart, not the key with its port
// groupOf gives the alerts of the row that alert i stands for.
const groupOf=i=>{const x=ALERTS[i];return x?(AGROUPS.get(alertGroupKey(x))||[[x,i]]).map(p=>p[0]):[]};
const eventKeys=list=>[...new Map(list.map(a=>[a.rule+'\x00'+a.key,a])).values()];
function alertCard(x,i,group){const rec=x.recovered,over=x.recovered_at,members=group.map(p=>p[0]),keys=eventKeys(members),open=AOPEN.has(alertGroupKey(x));
 const pill=rec?'<span class="sv-ok">Recovered</span>':x.severity?`<span class="sv-${esc(x.severity)}">${SVN[x.severity]||esc(x.severity)}</span>`:lv(x.level);
 const act=ME.role==='viewer'||x.shadow||x.no_notify||rec||over?'':(x.acked_by?`<button data-click="unackAlert" data-arg="${i}">Un-ack</button>`:`<button data-click="ackAlert" data-arg="${i}">Ack</button>`);
 const tags=(x.merged?`<span class="tag">${LBF('Related incident: {1} (notified separately)',esc(x.merged))}</span>`:'')+(x.muted?'<span class="tag">Muted (maintenance window, not notified)</span>':'')+
  (over?'<span class="tag"><span class="ok">'+LBF('Over since {1}',tt(over))+'</span></span>':'')+ackTag(x)+(x.shadow?'<span class="tag">Shadow (record only, not notified)</span>':'')+(x.no_notify?'<span class="tag">Info (recorded only, not pushed)</span>':'');
 const det=x.details&&x.details.length?`<div class="alert-details"><div class="hint">${LBF('Details {1}',x.details.length)}</div>${x.details.map(d=>'<div>'+esc(d)+'</div>').join('')}</div>`:'';
 const portLink=x.source==='traffic'?`<a class="tag" href="#monitored">${LB.tr('SNMP port poll')} · ${LB.tr('View port')}</a>`:'';
 const who=(x.host&&x.key&&x.key!==x.host?esc(x.key)+' '+alertHost(x.host,''):alertHost(x.key||x.host))+(keys.length>1?' <span class="hint">+'+(keys.length-1)+'</span>':'');
 const cnt=members.length>1?`<button type="button" class="agrp" data-click="alertOpen" data-arg="${i}" aria-expanded="${open}" aria-label="${esc(LBF('Details {1}',members.length))}" translate="no">×${members.length} ${open?'▴':'▾'}</button>`:
  !SRC[x.source]&&x.count>1?`<span class="acnt">${x.count} / ${esc(x.window)}</span>`:'';
 const can=members.filter(canAckAlert),selable=can.length>0,checked=selable&&can.every(a=>ASEL.has(alertSelKey(a)));
 const all=open&&members.length>1?'<div class="alist">'+members.slice(0,100).map(a=>`<div><time title="${t(a.time)}">${tt(a.time)}</time><b translate="no">${esc(a.key||a.host)}</b><span translate="no">${esc(cleanLine(a.text||a.message))}</span>${ackTag(a)}</div>`).join('')+'</div>':'';
 const chk=selable?`<input type="checkbox" class="achk"${checked?' checked':''} data-change="toggleAlertSel" data-arg="${i}" aria-label="Select alert (batch acknowledge)" title="Select to acknowledge in batches">`:'';
 return `<div class="acard ${rec||over?'recovered':'s-'+esc(x.severity||'info')}${x.shadow?' dim':''}${checked?' checked':''}"><span>${chk}</span><span class="ap">${pill}</span><b class="ar" title="${esc(x.rule)}">${esc(x.rule)}</b>
 <div class="am">${SRC[x.source]?'<span class="tag">'+SRC[x.source]+'</span> ':''}${portLink?portLink+' ':''}<span translate="no">${esc(cleanLine(x.text||x.message))}</span>${tags?' <span class="atags">'+tags+'</span>':''}</div>
 <span class="aw">${who}</span>${cnt||'<span></span>'}<time title="${t(x.time)}">${ago(x.time)}</time><span class="aa">${act}</span>${det||all?'<div class="ad">'+det+all+'</div>':''}</div>`}
function updateBatchBar(){const wrap=$('aBatchWrap'),btn=$('aBatchBtn'),allChk=$('aSelAll');if(!wrap||!btn)return;
 if((location.hash||'#mon')!=='#mon'){wrap.style.display='none';btn.style.display='none';return}
 const selable=ASHOW.filter(([x])=>canAckAlert(x));
 if(!selable.length){wrap.style.display='none';btn.style.display='none';return}
 wrap.style.display='inline-flex';
 const chosen=selable.filter(([x])=>ASEL.has(alertSelKey(x))),selCnt=chosen.length;
 if(allChk){allChk.checked=selCnt===selable.length;allChk.indeterminate=selCnt>0&&selCnt<selable.length}
 btn.style.display=selCnt?'':'none';btn.textContent=LBF('Batch acknowledge ({1})',eventKeys(chosen.map(p=>p[0])).length)}
function renderAlerts(){const all=ALERTS.map((x,i)=>[x,i]),pick=AFILTER==='new'?all.filter(([x])=>isLive(x)&&!x.muted&&!x.acked_by):all;
 AGROUPS=new Map();for(const p of pick){const k=alertGroupKey(p[0]);AGROUPS.has(k)?AGROUPS.get(k).push(p):AGROUPS.set(k,[p])}
 const groups=[...AGROUPS.values()],show=groups.slice(0,60);ASHOW=show.flat();
 const validKeys=new Set(all.filter(([x])=>canAckAlert(x)).map(([x])=>alertSelKey(x)));
 for(const k of[...ASEL])if(!validKeys.has(k))ASEL.delete(k);
 $('afNew').classList.toggle('on',AFILTER==='new');$('afAll').classList.toggle('on',AFILTER==='all');
 // The row shows the newest alert that still asks for somebody, else the newest one.
 $('alerts').innerHTML=show.length?show.map(g=>alertCard(...(g.find(([x])=>canAckAlert(x))||g[0]),g)).join(''):
  `<div class="empty" style="grid-column:1/-1">${ICON.ok}<b>${AFILTER==='new'?'No unacknowledged alerts':'No alerts'}</b><span class="hint">${AFILTER==='new'?'Acknowledged, muted and recovered alerts are under “All”.':'Alerts appear here when a rule matches.'}</span></div>`;
 $('aMore').textContent=groups.length>show.length?LBF('Showing the latest {1} of {2}',show.length,groups.length):'';
 updateBatchBar()}
function alertFilter(a){AFILTER=a;renderAlerts()}
const isLive=x=>!x.recovered&&!x.recovered_at&&!x.shadow&&!x.no_notify;
async function loadHealth(){if(Date.now()-HEALTH.at<30000)return;HEALTH.at=Date.now();try{HEALTH={...(await get('/api/v1/health')),at:Date.now()}}catch(e){}}
function renderHero(s,ig,idle){const recent=ALERTS.filter(x=>!x.recovered&&!x.shadow&&!x.no_notify&&Date.now()-new Date(x.time)<36e5),open=recent.filter(x=>isLive(x)&&!x.muted&&!x.acked_by),
  // An alert is an hour old and nobody has looked at it, but the port is still down: that is not "all clear".
  still=INC.open.filter(x=>x.auto_recovers&&Date.now()-new Date(x.last_seen)>=36e5),
  crit=open.filter(x=>x.severity==='critical'||['emerg','alert','crit'].includes(x.level)),bad=(HEALTH.checks||[]).filter(c=>!c.ok);
 let k='ok',icon=ICON.ok,title='All clear',sub='No alerts need attention in the last 60 minutes';
 if(idle){k='idle';icon=ICON.idle;title='Awaiting logs';sub='No incoming logs yet. Verify the listen address under System › Receive.'}
 else if(crit.length||HEALTH.status==='fail'){k='crit';icon=ICON.warn;
  if(crit.length){title=LBF('{1} critical alerts',crit.length);sub=`${LBF('Latest:')} <b translate="no">${esc(LB.tr(crit[0].rule))}</b> · ${esc(crit[0].key||crit[0].host||'')} · ${ago(crit[0].time)}`}
  else{title='Logbell itself has a fault';sub=selfTrouble(bad)}}
 else if(open.length||still.length||HEALTH.status==='degraded'){k='warn';icon=ICON.warn;
  if(open.length){title=LBF('{1} alerts need attention',open.length);sub=`${LBF('Latest:')} <b translate="no">${esc(LB.tr(open[0].rule))}</b> · ${esc(open[0].key||open[0].host||'')} · ${ago(open[0].time)}`}
  else if(still.length){title=LBF('{1} problems are not over yet',still.length);sub=`${LBF('Latest:')} <b translate="no">${esc(LB.tr(still[0].rule))}</b> · ${esc(still[0].key||still[0].host||'')} · ${ago(still[0].last_seen)} · <a href="#incidents">${LB.tr('View incidents')}</a>`}
  else{title='Logbell itself needs attention';sub=selfTrouble(bad)}}
 const h=$('hero');h.className='card span4 hero '+k;$('orb').innerHTML=icon;$('heroT').textContent=title;$('heroS').innerHTML=sub;
 $('nalerts').textContent=recent.length;$('kAl').classList.toggle('bad',open.length>0)}
let REFRESH_SEQ=0;
async function refresh(){
 // Overlapping refreshes (5s timer plus the one after an ack) must not let
 // a slow pre-ack reply land last and resurrect acknowledged cards.
 const seq=++REFRESH_SEQ;
 const[st,a,inc]=await Promise.all([get('/api/v1/stats'),get('/api/v1/alerts'),get('/api/v1/incidents?state=firing&limit=500'),loadHealth()]),s=st.store,ig=st.ingest;
 if(seq!==REFRESH_SEQ)return;
 INC.open=inc.incidents;const n=inc.stats.firing;$('incN').hidden=!n;$('incN').textContent=n>99?'99+':n;document.title=(n?'('+n+') ':'')+'Logbell';
 if(location.hash==='#incidents')loadIncidents();
 ALERTS=a;$('total').textContent=s.total;
 $('drop').innerHTML=ig.dropped+ig.kernel_dropped?`<span class="bad">${LBF('Dropped in total {1} (received {2})',ig.dropped+ig.kernel_dropped,ig.received)}</span>`:LBF(ig.store_dropped?'{1} received since start':'{1} received since start, none dropped',ig.received);
 if(ig.store_dropped)$('drop').insertAdjacentHTML('beforeend','<br><span class="bad">'+LBF('{1} logs could not be saved; alerts were not affected',ig.store_dropped)+'</span>');
 if(ig.filtered)$('drop').insertAdjacentHTML('beforeend','<br>'+LBF('{1} dropped by rules',ig.filtered));
 if(ig.unrecognized)$('drop').insertAdjacentHTML('beforeend',`<br><a href="#archive">${LB.tr('Unrecognized')} ${ig.unrecognized} </a>`);
 const idle=ig.received===0&&!s.total&&!s.any;
 $('errs').textContent=['emerg','alert','crit','error'].reduce((x,k)=>x+(s.by_level[k]||0),0);
 $('nhosts').textContent=s.hosts??(s.top_hosts||[]).length;
 const mx=Math.max(1,...s.per_min),now=Date.now();$('bars').innerHTML=s.per_min.map((n,i)=>{const d=new Date(now-(s.per_min.length-1-i)*6e4);return `<i style="height:${Math.max(n/mx*100,3)}%" title="${p2(d.getHours())}:${p2(d.getMinutes())} · ${n}"></i>`}).join('');
 const hm=Math.max(1,...(s.top_hosts||[]).map(h=>h.count));
 $('hosts').innerHTML=(s.top_hosts||[]).map(h=>`<div class="toprow"><a href="#" data-click="filterHost" data-arg="${esc(h.host)}">${esc(h.host)}</a><b>${h.count}</b><div class="bar"><i style="width:${h.count/hm*100}%"></i></div></div>`).join('')||'<div class="hint">No data</div>';
 renderHero(s,ig,idle);renderAlerts();
 document.querySelectorAll('#p-mon .skel').forEach(e=>e.classList.remove('skel'));
 loadHandling()}
const SRC={smart:'Incident recognition'};
let ALERTS=[],HANDLING={acks:[],mutes:[]};

// ---------- Incidents ----------
let INC={open:[],list:[],stats:{}},INCF='open',INC_SEQ=0; // open: unacknowledged ones, for the badge and the headline; list: what the page shows
const dur=s=>{s=Math.max(0,Math.round(s));const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);
 return s<60?LBF('{1} s',s):[d&&LBF('{1} d',d),h&&LBF('{1} h',h),!d&&m&&LBF('{1} min',m)].filter(Boolean).join(' ')};
const ENDED={'@recovery':'Recovered','@quiet':'No further alerts','@unwatched':'No longer monitored'};
const endedBy=x=>ENDED[x.resolved_by]?LB.tr(ENDED[x.resolved_by]):x.resolved_by?LBF('Closed by {1}',x.resolved_by):LB.tr('Closed');
async function loadIncidents(){const seq=++INC_SEQ,since=new Date(Date.now()-$('incRange').value*36e5).toISOString().slice(0,19)+'Z';
 const r=await get('/api/v1/incidents?limit=1000&since='+since);if(seq!==INC_SEQ)return;
 INC.list=r.incidents;INC.stats=r.stats;renderIncidents()}
function incFilter(f){INCF=f;for(const k of['open','closed','all'])$('inf-'+k).classList.toggle('on',k===f);renderIncidents()}
function incRow(x,from,now){const open=x.state!=='resolved',t0=new Date(x.first_seen),t1=open?new Date(now):new Date(x.resolved_at),span=now-from,
  pos=d=>Math.min(100,Math.max(0,(d-from)/span*100)),l=pos(t0),w=Math.max(0,pos(t1)-l),ack=x.acked_at&&new Date(x.acked_at)>from?`<u style="left:${pos(new Date(x.acked_at))}%"></u>`:'';
 const when=t(x.first_seen)+' – '+(open?LB.tr('now'):t(x.resolved_at)),sev=incSev(x);
 const state=open?`<span class="sv-${sev}">${SVN[sev]}</span>`:`<span class="${x.resolved_by==='@recovery'?'sv-ok':'tag'}">${esc(endedBy(x))}</span>`;
 const note=[x.state==='acked'?esc(LBF(x.ack_permanent?'Acknowledged (this type muted): {1}':'Acknowledged by {1}',x.acked_by))+(x.ack_comment?' ('+esc(x.ack_comment)+')':''):'',
  x.merged?LBF('Related incident: {1} (notified separately)',esc(x.merged)):''].filter(Boolean).join(' · ');
 const acts=ME.role==='viewer'||!open?'':(x.state==='acked'?`<button data-click="incUnack" data-arg="${x.id}">Un-ack</button>`:`<button data-click="incAck" data-arg="${x.id}">Ack</button>`)+`<button data-click="incClose" data-arg="${x.id}">Close</button>`;
 return `<div class="inc s-${sev}${open?'':' closed'}" id="inc${x.id}"><div><div class="ih">${state}<b>${esc(x.rule)}</b><span class="ik" translate="no">${esc(x.key||x.host||'')}</span></div>
  <div class="im" translate="no" title="${esc(x.summary)}">${esc(cleanLine(x.summary))}</div>${note?`<div class="is">${note}</div>`:''}</div>
  <div class="it" role="img" title="${esc(when)}" aria-label="${esc(when)}"><i style="left:${l}%;width:${w}%"></i>${ack}</div>
  <div class="id" title="${esc(when)}"><b>${dur((t1-t0)/1000)}</b>${x.occurrence_count>1?`<span class="hint" title="${LB.tr('Alerts')}">×${x.occurrence_count}</span>`:''}</div>
  <div class="ia">${acts}<button data-click="incLogs" data-arg="${x.id}">Logs</button></div></div>`}
function renderIncidents(){const s=INC.stats,q=$('incQ').value.trim().toLowerCase(),hours=+$('incRange').value,now=Date.now();
 $('incFiring').textContent=s.firing||0;$('kInc').classList.toggle('bad',s.firing>0);$('incAcked').textContent=s.acked||0;$('incClosed').textContent=s.resolved_24h||0;$('incMttr').textContent=s.avg_mttr_sec?dur(s.avg_mttr_sec):'-';
 const pick=INC.list.filter(x=>(INCF==='all'||(x.state!=='resolved')===(INCF==='open'))&&(!q||[x.rule,LB.tr(x.rule),x.key,x.host,x.addr,x.summary].join(' ').toLowerCase().includes(q))),show=pick.slice(0,200);
 $('incMore').textContent=pick.length>show.length?LBF('Showing the latest {1} of {2}',show.length,pick.length):'';
 $('incList').innerHTML=show.length?`<div class="inc-ax" aria-hidden="true"><span></span><span class="ax"><span>${hours>24?LBF('{1} d ago',hours/24):LBF('{1} h ago',hours)}</span><span>${LB.tr('now')}</span></span><span>Duration</span><span></span></div>`+show.map(x=>incRow(x,now-hours*36e5,now)).join(''):
  `<div class="empty">${ICON.ok}<b>${q?'No incidents match':INCF==='open'?'No open incidents':'No incidents in this period'}</b></div>`}
// Versions up to 3.7.2 stored the level of the device's log here, not the level of the rule.
const incSev=x=>SVN[x.severity]?x.severity:['emerg','alert','crit'].includes(x.severity)?'critical':['error','warning'].includes(x.severity)?'warning':'info';
const incAt=id=>INC.list.find(x=>x.id===id);
async function incAck(id){const x=incAt(id);if(!x)return;
 const r=await dlg({title:'Acknowledge this incident',body:'Acknowledging tells the others that somebody is on it. By default nothing is silenced and further alerts still notify.',field:'Note (optional)',select:{label:'Silence repeat notifications',options:ACK_SILENCE},check:'Never send this kind again (permanent, until manually unacknowledged)',sub:x.rule+' / '+x.key,ok:'Ack'});
 if(r===null||r===false)return;await api('POST','/api/v1/incidents/'+id+'/ack',{comment:r.value,silence_minutes:+r.select,permanent:!!r.check});toast('Acknowledged');refresh()}
async function incUnack(id){const x=incAt(id);if(!x)return;await api('DELETE','/api/v1/alerts/ack?rule='+encodeURIComponent(x.rule)+'&key='+encodeURIComponent(x.key));refresh()}
async function incClose(id){const x=incAt(id);if(!x)return;
 if(!await dlg({title:'Close this incident?',body:'Use this when the problem is over and nothing reports it. If it goes on, the next alert opens a new incident and notifies.',sub:x.rule+' / '+x.key,ok:'Close incident'}))return;
 await api('POST','/api/v1/incidents/'+id+'/resolve',{});toast('Closed');refresh()}
// The logs of the device around the incident, from shortly before it began.
async function incLogs(id){const x=incAt(id);if(!x)return;location.hash='#history';await histInit();
 const at=d=>{const n=new Date(d);return `${n.getFullYear()}-${p2(n.getMonth()+1)}-${p2(n.getDate())}T${p2(n.getHours())}:${p2(n.getMinutes())}`};
 $('hKind').value='logs';document.querySelectorAll('.hLog').forEach(e=>e.style.display='');$('hHost').value=x.host||x.addr||'';$('hQ').value='';$('hSev').value='-1';$('hEv').value='';
 $('hFrom').value=at(new Date(x.first_seen)-3e5);$('hTo').value=x.resolved_at?at(+new Date(x.resolved_at)+3e5):'';histSearch()}
function handlingTags(x){return (x.muted?'<br><span class="tag">Muted (maintenance window, not notified)</span>':'')+
 (ackTag(x)?'<br>'+ackTag(x):'')+
 (x.shadow?'<br><span class="tag">Shadow (record only, not notified)</span>':'')+
 (x.no_notify?'<br><span class="tag">Info (recorded only, not pushed)</span>':'')}
let MUTE_OPT_AT=0,MUTE_OPT_SIG='';
async function loadMuteOptions(){if(Date.now()-MUTE_OPT_AT<60000)return;MUTE_OPT_AT=Date.now();
 try{const[rules,srcs,devs]=await Promise.all([get('/api/v1/rules'),get('/api/v1/sources'),get('/api/v1/portmon').catch(()=>[])]);
  const rn=[...new Set((rules||[]).map(r=>r.name).filter(Boolean))].sort((a,b)=>a.localeCompare(b,'zh-CN'));
  const hostMap=new Map((srcs||[]).map(x=>[x.host||x.source,x]));
  for(const d of devs||[]){const v=d.name||d.addr;if(v&&!hostMap.has(v))hostMap.set(v,{host:v,source:d.addr})}
  // a source is known by its latest device only; behind a relay there are many, so those seen in alerts and logs are offered as well
  for(const x of[...ALERTS,...INC.open,...LOGS.values()])if(x.host&&!hostMap.has(x.host))hostMap.set(x.host,{});
  const hosts=[...hostMap.entries()].filter(([v])=>v).sort((a,b)=>a[0].localeCompare(b[0],'zh-CN'));
  const sig=JSON.stringify([rn,hosts.map(([v])=>v)]);if(sig===MUTE_OPT_SIG)return;MUTE_OPT_SIG=sig;
  const fill=(id,all,items)=>{const el=$(id),cur=el.value;el.innerHTML='<option value="">'+all+'</option>'+items.map(([v,l])=>'<option value="'+esc(v)+'">'+esc(l)+'</option>').join('');el.value=[...el.options].some(o=>o.value===cur)?cur:''};
  fill('m_rule','All rules',rn.map(n=>[n,n]));fill('log_rule','All rules',rn.map(n=>[n,n]));
  fill('m_host','All devices',hosts.map(([v,x])=>[v,x.host&&x.source&&x.host!==x.source?v+' ('+x.source+')':v]));
 }catch(e){MUTE_OPT_AT=0}} // try again with the next refresh, not in a minute
async function loadHandling(){loadMuteOptions();try{HANDLING=await get('/api/v1/handling')}catch(e){return}
 const act=HANDLING.mutes.filter(m=>m.active);$('muteN').textContent=act.length?LBF('{1} active',act.length):'';
 $('muteBanner').innerHTML=act.length?'<p class="hint"><span class="bad">Maintenance window active: </span>('+act.length+'): '+
  act.map(m=>esc(m.rule||LB.tr('All rules'))+' / '+esc(m.host||LB.tr('All devices'))+' '+LB.tr('until')+' '+t(m.ends_at)).join('; ')+'. '+LB.tr('Matching alerts are recorded only, not notified.')+'</p>':'';
 $('muteTbl').innerHTML=HANDLING.mutes.length?'<tr><th>Scope</th><th>Starts</th><th>Ends</th><th>Status</th><th>Reason</th><th>Created by</th><th></th></tr>'+
  HANDLING.mutes.map(m=>`<tr><td>${esc(m.rule||'All rules')} / ${esc(m.host||'All devices')}</td><td>${t(m.starts_at)}</td><td>${t(m.ends_at)}</td><td>${m.active?'<span class="bad">Active</span>':'Not started'}</td><td>${esc(m.reason||'')}</td><td>${esc(m.created_by)}</td><td>${ME.role!=='viewer'?`<button class="btn-d" data-click="delMute" data-arg="${m.id}">End now</button>`:''}</td></tr>`).join('')
  :'<tr><td class="mut">No maintenance windows</td></tr>'}
// Ack covers all cards of this rule+key at or before the latest unacked card on screen,
// so repeated hits already present clear in one click while future firings still notify.
function latestUnackedTime(rule,key,fallback){let maxT=fallback;
 for(const a of ALERTS)if(a.rule===rule&&a.key===key&&isLive(a)&&!a.acked_by&&a.time&&(!maxT||new Date(a.time)>new Date(maxT)))maxT=a.time;
 return maxT}
const ACK_SILENCE=[[0,'No silence (default, keep sending)'],[10,'Hold for 10 minutes'],[30,'Hold for 30 minutes'],[60,'Hold for 1 hour'],[240,'Hold for 4 hours']];
// One answer for a whole row: every port or object of it that still asks for somebody.
async function ackRow(list){const items=eventKeys(list).map(x=>({rule:x.rule,key:x.key,since:latestUnackedTime(x.rule,x.key,x.time)}));
 const r=await dlg({title:LBF('Batch acknowledge {1} alerts',items.length),body:'The selected alerts are acknowledged together, and each one also clears all current alerts of its same event (same rule and key). By default nothing is silenced and later alerts of the same events still notify; choose a silence period or tick "Never send this kind again" if needed.',field:'Note (optional)',select:{label:'Silence repeat notifications',options:ACK_SILENCE},check:'Never send this kind again (permanent, until manually unacknowledged)',ok:'Batch acknowledge'});
 if(r===null)return;try{await api('POST','/api/v1/alerts/ack/batch',{items,comment:r.value,silence_minutes:+r.select,permanent:!!r.check});refresh();toast(LBF('Acknowledged {1} alerts',items.length))}catch(e){toast(e.message,'bad')}}
async function ackAlert(i){const open=groupOf(i).filter(canAckAlert);if(eventKeys(open).length>1)return ackRow(open);const x=ALERTS[i];if(!x)return;
 const r=await dlg({title:'Acknowledge this alert',body:'All current alerts of this same event (same rule and key) are acknowledged together. By default nothing is silenced and later alerts of the same event still notify; choose a silence period or tick "Never send this kind again" if needed.',field:'Note (optional)',select:{label:'Silence repeat notifications',options:ACK_SILENCE},check:'Never send this kind again (permanent, until manually unacknowledged)',sub:x.rule+' / '+x.key,ok:'Ack'});
 if(r===null)return;try{await api('POST','/api/v1/alerts/ack',{rule:x.rule,key:x.key,since:latestUnackedTime(x.rule,x.key,x.time),comment:r.value,silence_minutes:+r.select,permanent:!!r.check});refresh();toast('Acknowledged')}catch(e){toast(e.message,'bad')}}
async function batchAckAlerts(){const items=[],seen=new Set();
 // Several selected cards can share one rule+key; one item with the latest since covers them all.
 for(const x of ALERTS)if(canAckAlert(x)&&ASEL.has(alertSelKey(x))&&!seen.has(x.rule+'\x00'+x.key)){seen.add(x.rule+'\x00'+x.key);items.push({rule:x.rule,key:x.key,since:latestUnackedTime(x.rule,x.key,x.time)})}
 if(!items.length){toast('Select the alerts to acknowledge first','bad');return}
 const r=await dlg({title:LBF('Batch acknowledge {1} alerts',items.length),body:'The selected alerts are acknowledged together, and each one also clears all current alerts of its same event (same rule and key). By default nothing is silenced and later alerts of the same events still notify; choose a silence period or tick "Never send this kind again" if needed.',field:'Note (optional)',select:{label:'Silence repeat notifications',options:ACK_SILENCE},check:'Never send this kind again (permanent, until manually unacknowledged)',ok:'Batch acknowledge'});
 if(r===null)return;try{await api('POST','/api/v1/alerts/ack/batch',{items,comment:r.value,silence_minutes:+r.select,permanent:!!r.check});
  ASEL.clear();refresh();toast(LBF('Acknowledged {1} alerts',items.length))}catch(e){toast(e.message,'bad')}}
async function unackAlert(i){try{for(const x of eventKeys(groupOf(i).filter(a=>a.acked_by||a.ack_permanent)))await api('DELETE','/api/v1/alerts/ack?rule='+encodeURIComponent(x.rule)+'&key='+encodeURIComponent(x.key));refresh()}catch(e){toast(e.message,'bad')}}
async function createMute(){const v=$('m_dur').value;let mins;
 if(v==='tonight'){const e=new Date();e.setDate(e.getDate()+1);e.setHours(8,0,0,0);mins=Math.max(1,Math.round((e-Date.now())/6e4))}else mins=+v*60;
 const rule=$('m_rule').value.trim(),host=$('m_host').value.trim(),all=!rule&&!host;
 if(all&&!await confirmD('Neither rule nor device is set: this will mute alert notifications for ALL rules and ALL devices. Continue?'))return;
 try{const r=await api('POST','/api/v1/mutes',{rule,host,all,duration_minutes:mins,reason:$('m_reason').value.trim()});
  $('m_msg').textContent=(r.warnings&&r.warnings.length)?LBF('Created. Note: {1}',r.warnings.join('; ')):'Created';
  $('m_rule').value=$('m_host').value=$('m_reason').value='';toast('Maintenance window created');loadHandling()}catch(e){$('m_msg').textContent=e.message}}
async function delMute(id){if(!await confirmD('End this maintenance window early? Matching alerts will notify again.'))return;
 try{await api('DELETE','/api/v1/mutes?id='+id);loadHandling()}catch(e){toast(e.message,'bad')}}
['q','host','sev','log_rule'].forEach(id=>$(id).addEventListener('input',searchLogs));
// The pushed logs take one connection for as long as they are wanted, and over plain HTTP a browser opens only six to one server, all tabs together.
// So only a tab that shows the Live page right now holds one; if every tab did, the seventh would never load.
let ES=null,GAP=false; // GAP: logs may have arrived that this page was not told of
function stream(){
 if(document.hidden||!$('p-mon').classList.contains('on')){if(ES){ES.close();ES=null;GAP=true}return}
 if(ES)return;
 const es=ES=new EventSource('/api/v1/stream');
 es.onerror=()=>{GAP=true;if(es.readyState===EventSource.CLOSED&&ES===es){ES=null;setTimeout(stream,5000)}}; // mostly the browser connects again by itself, but not after an error page
 es.onopen=()=>{if(GAP&&!held())loadLogs()};
 // Live-pushed logs are not stored yet and have no server id: give them a local negative id so the row can expand, copy, and create rules (details use only the log itself)
 es.onmessage=e=>{const m=JSON.parse(e.data);if(!match(m))return;m.id=--LID;
  if(held()){BUF++;updateHold();return}
  INQ.push(m);if(!RAF)RAF=requestAnimationFrame(flushLogs)}}
$('follow').addEventListener('change',()=>{if($('follow').checked){BUF=0;loadLogs()}else updateHold()});
document.addEventListener('visibilitychange',stream);
$('logs').addEventListener('scroll',()=>{if(!held()&&(BUF||GAP))loadLogs();else if(BUF)updateHold()},{passive:true});
$('fold').checked=localStorage.getItem('logbell.fold')!=='0';
$('fold').addEventListener('change',()=>{localStorage.setItem('logbell.fold',$('fold').checked?'1':'0');loadLogs()});
$('logs').addEventListener('keydown',e=>{if(e.target.closest&&e.target.closest('button'))return;const r=e.target.closest&&e.target.closest('.lrow');if(r&&(e.key==='Enter'||e.key===' ')){e.preventDefault();toggleLog(+r.id.slice(2))}});

// ---------- Page switching ----------
// System sub-pages (overview, receive, ...) share one page element: route() shows
// only the cards whose data-sec names the current hash.
const SYSSEC=['system','receive','archive','backup'];
function route(){const hash=(location.hash||'#mon').slice(1);
 const h=hash==='https'?'system':hash==='sources'?'archive':hash;
 const sys=SYSSEC.includes(h);
 const G=sys?'sys':{mon:'mon',incidents:'mon',history:'mon',rules:'mon',notify:'mon',ports:'mon',monitored:'mon',users:'sys',audit:'sys'}[h]||'mon';
 document.querySelectorAll('#top a').forEach(a=>a.classList.toggle('on',a.dataset.g===G));
 document.querySelectorAll('#sub>span').forEach(x=>x.style.display=x.dataset.g===G?'':'none');
 document.querySelectorAll('#sub a').forEach(a=>a.classList.toggle('on',a.getAttribute('href')==='#'+h));
 document.querySelectorAll('.page').forEach(p=>p.classList.toggle('on',p.id==='p-'+(sys?'system':h)));
 if(sys)document.querySelectorAll('#p-system [data-sec]').forEach(c=>c.classList.toggle('sec-off',c.dataset.sec!==h));
 if(h!=='mon'){const bw=$('aBatchWrap'),bb=$('aBatchBtn');if(bw)bw.style.display='none';if(bb)bb.style.display='none'}
 if(h==='rules')loadRules();if(h==='notify')loadTargets();if(h==='ports')loadPortMon();if(h==='monitored')loadMonitored();if(h==='users')loadUsers();if(h==='audit')loadAudit();if(sys)loadSys();if(h==='incidents')loadIncidents();if(h==='history')histInit();stream()}
addEventListener('hashchange',route);
const send=api;

// ---------- Rules ----------
let RULES=[],EDIT=null,CAT=null,EVSEL=new Set(); // EDIT: the rule in the editor as it was opened, null for a new one
const SEV=['emerg','alert','crit','error','warning','notice','info','debug'];
const SVN={critical:'Critical',warning:'Warning',info:'Info'};
const FIELDS={interface:'Port',port_desc:'Port description',state:'State up/down',src_ip:'Source IP (login)',user:'Username',status:'HTTP status',
 method:'HTTP method',path:'URL path',client_ip:'Client IP',duration_ms:'Duration ms',upstream:'Upstream',upstream_status:'Upstream status',
 backend:'Backend',server:'Backend server',host:'Device name',source:'Source address',vendor:'Vendor format',module:'Module',mnemonic:'Mnemonic',
 message:'Message',raw:'Log text',severity:'Level number 0-7',level:'Level name',neighbor:'Neighbor'};
async function catalog(){if(!CAT){CAT=await get('/api/v1/catalog');CAT.by=Object.fromEntries(CAT.events.map(e=>[e.id,e]));
 $('fieldList').innerHTML=Object.entries(FIELDS).map(([k,v])=>`<option value="${k}">${v}</option>`).join('')}return CAT}
const evName=id=>CAT&&CAT.by[id]?CAT.by[id].name:id;
const evKw=id=>CAT&&CAT.by[id]?(CAT.by[id].keywords||CAT.by[id].hint||''):'';
function condHtml(x){
 const parts=[];
 if(x.events&&x.events.length){
  const evs=x.events.map(id=>{const k=evKw(id),h=CAT?.by[id]?.hint;return '<b title="'+esc(k)+'">'+esc(evName(id))+'</b>'+(h?' <span class="hint">'+esc(LB.tr(h))+'</span>':'')}).join('<br>');
  parts.push(evs);
 }
 if(x.conds&&x.conds.length){parts.push(x.conds.map(c=>esc((FIELDS[c.field]||c.field)+' '+(CAT?CAT.ops[c.op]:c.op)+(c.value?' '+c.value:''))).join('; '))}
 if(x.match)parts.push('Keyword <code class="kw-inline">'+esc(x.match)+'</code>');
 if(x.exclude)parts.push('exclude <code class="kw-inline">'+esc(x.exclude)+'</code>');
 if(x.module)parts.push('Module <code>'+esc(x.module)+'</code>');
 if(x.mnemonic)parts.push('Mnemonic <code>'+esc(x.mnemonic)+'</code>');
 if(x.max_severity!=null)parts.push(esc(LBF('{1} and above',LB.tr(SEV[x.max_severity]))));
 if(x.hosts&&x.hosts.length)parts.push(LB.tr('Devices')+' '+esc(x.hosts.join(',')));
 return parts.join('<br>')||'-';
}
function trig(x){if(x.absent)return LBF('Absent for more than {1}',esc(durText(x.absent)));let s=x.ratio_pct>0?LBF('Ratio ≥ {2}% within {1}',esc(durText(x.window)),x.ratio_pct):x.count>1?LBF('At least {2} times within {1}',esc(durText(x.window)),x.count):LB.tr('Right away, the first time');
 if(x.group_fields&&x.group_fields.length)s+='<br><span class="hint">'+LBF('counted separately by {1}',x.group_fields.map(f=>esc(LB.tr(FIELDS[f]||f))).join(', '))+'</span>';return s}
let RULE_NEW='',RULE_HEALTH={},RULE_SORT={key:'enabled',dir:-1};
function durSec(v){const m=String(v||'').match(/^(\d+(?:\.\d+)?)(ms|s|m|h|d)$/);if(!m)return 0;return +m[1]*({ms:.001,s:1,m:60,h:3600,d:86400}[m[2]]||1)}
const SEV_ORD={critical:3,warning:2,info:1};
function ruleSortVal(x,idx,k){switch(k){
 case 'enabled':return x.enabled?1:0;
 case 'name':return x.name||'';
 case 'mode':return {on:0,shadow:1,drop:2,off:3}[ruleModeOf(x)];
 case 'severity':return x.mode==='drop'?0:(SEV_ORD[x.severity||'warning']||0);
 case 'cond':return condHtml(x).replace(/<[^>]+>/g,' ');
 case 'trig':return x.mode==='drop'?'':trig(x).replace(/<[^>]+>/g,' ');
 case 'cooldown':return x.mode==='drop'?-1:durSec(x.cooldown);
 case 'health':return (RULE_HEALTH[x.name]&&RULE_HEALTH[x.name].matches_7d)||0;
 default:return idx}}
function sortRules(k){if(RULE_SORT.key===k)RULE_SORT.dir=-RULE_SORT.dir;else{RULE_SORT.key=k;RULE_SORT.dir=1}renderRules()}
// The list can be narrowed to one level, and the rules ticked in it switched on or off or given another level together.
let RLV='';const RSEL=new Set(),LEVELS=['critical','warning','info'],ruleLevel=x=>x.mode==='drop'?'':x.severity||'warning';
const shownRules=()=>RULES.filter(x=>!RLV||ruleLevel(x)===RLV);
function ruleBar(ro){const tab=(l,name,n)=>`<button type="button" class="${RLV===l?'on':''}" aria-pressed="${RLV===l}" data-click="showLevel" data-arg="${l}"><span>${name}</span> <b>${n}</b></button>`;
 const set=(what,label)=>`<button type="button" data-click="bulkRules" data-arg="${what}">${label}</button>`;
 $('ruleBar').innerHTML='<div class="seg" role="group" aria-label="Level">'+tab('','All rules',RULES.length)+LEVELS.map(l=>tab(l,SVN[l],RULES.filter(x=>ruleLevel(x)===l).length)).join('')+'</div>'+
  (ro||!RSEL.size?'':'<span class="rule-bulk"><b>'+LBF('{1} selected',RSEL.size)+'</b>'+set('on','Enable')+set('off','Disable')+'<span class="hint">Set level</span>'+LEVELS.map(l=>set(l,`<span class="lv sv-${l}">${SVN[l]}</span>`)).join('')+'</span>')}
function showLevel(l){RLV=l;RSEL.clear();renderRules()}
function selRule(i,on){on?RSEL.add(RULES[i].name):RSEL.delete(RULES[i].name);renderRules()}
function selAllRules(on){for(const x of shownRules())on?RSEL.add(x.name):RSEL.delete(x.name);renderRules()}
async function bulkRules(what){const sel=new Set(RSEL);let n=0;
 const change=what==='on'?r=>!r.enabled&&{...r,enabled:true}:what==='off'?r=>r.enabled&&{...r,enabled:false}:r=>r.mode!=='drop'&&ruleLevel(r)!==what&&{...r,severity:what};
 try{await saveRules(rs=>{n=0;return rs.map(r=>{const next=sel.has(r.name)&&change(r);if(!next)return r;n++;return next})});toast(LBF('{1} rules changed',n))}catch(e){toast(e.message,'bad')}}
function renderRules(){const ro=ME.role==='viewer';$('tplBtn').hidden=$('newRule').hidden=ro; // a viewer can look, and gets no buttons that would be refused
 const names=new Set(RULES.map(r=>r.name));for(const n of RSEL)if(!names.has(n))RSEL.delete(n);
 if(RULE_NEW)RLV=''; // the rule just saved has to be there to be shown
 ruleBar(ro);
 const shown=shownRules(),pick=x=>ro?'':`<td class="mg pick-rule"><input type="checkbox" aria-label="${esc(LB.tr(x.name))}" ${RSEL.has(x.name)?'checked':''} data-change="selRule" data-arg="${RULES.indexOf(x)}" data-checked></td>`;
 const th=(k,lbl,st='')=>{const on=RULE_SORT.key===k;return `<th class="sortable${on?' on':''}"${st?' style="'+st+'"':''} data-click="sortRules" data-arg="${k}" title="Click to sort">${LB.tr(lbl)}${on?(RULE_SORT.dir>0?' ▲':' ▼'):''}</th>`};
 const rows=RULES.map((x,i)=>({x,i})).filter(({x})=>!RLV||ruleLevel(x)===RLV).sort((a,b)=>{
  const va=ruleSortVal(a.x,a.i,RULE_SORT.key),vb=ruleSortVal(b.x,b.i,RULE_SORT.key);
  let c=(typeof va==='number'&&typeof vb==='number')?va-vb:String(va).localeCompare(String(vb),'zh-CN');
  if(c===0)c=a.i-b.i;
  return c*RULE_SORT.dir});
 const all=shown.length>0&&shown.every(x=>RSEL.has(x.name));
 $('ruleTbl').innerHTML='<tr>'+(ro?'':`<th style="width:34px"><input type="checkbox" aria-label="Select all" ${all?'checked':''} data-change="selAllRules" data-checked></th>`)+th('seq','No.','width:52px')+th('enabled','Enabled','width:50px')+th('name','Name')+th('mode','Mode')+th('severity','Level')+th('cond','Conditions')+th('trig','Trigger')+th('cooldown','Cooldown')+th('health','Health (7d)')+'<th style="width:110px"></th></tr>'+
 rows.map(({x,i})=>`<tr class="${x.enabled?'':'row-off'}">${pick(x)}<td class="mg"><span class="rule-idx">#${i+1}</span></td><td><input type="checkbox" class="switch" aria-label="Enabled" ${x.enabled?'checked':''} ${ro?'disabled':''} data-change="toggleRule" data-arg="${i}" data-checked></td>
 <td class="main">${esc(LB.tr(x.name))}</td><td class="mg"><span class="tag mode-${ruleModeOf(x)}">${MODE_SHORT[ruleModeOf(x)]}</span></td><td>${x.mode==='drop'?'-':`<span class="lv sv-${esc(x.severity||'warning')}">${SVN[x.severity||'warning']}</span>`}</td><td class="wide">${condHtml(x)}</td><td class="mg">${x.mode==='drop'?'Drop on match':trig(x)}</td><td class="mg">${x.mode==='drop'?'-':(!x.cooldown||x.cooldown==='0s'?'<span class="hint">No silence</span>':esc(durText(x.cooldown)))}</td><td>${healthCell(RULE_HEALTH[x.name])}</td>
 <td>${ro?'':`<button data-click="openRule" data-arg="${i}">Edit</button> <button class="btn-d mg" data-click="delRule" data-arg="${i}">Delete</button>`}</td></tr>`).join('');
 if(TPL&&!$('tplBox').hidden)renderTpl();
 if(RULE_NEW){const i=RULES.findIndex(x=>x.name===RULE_NEW),b=$('ruleTbl').querySelector(`[data-click=openRule][data-arg="${i}"]`);RULE_NEW='';
  if(b){const r=b.closest('tr');r.classList.add('row-new');r.scrollIntoView({block:'center'})}}} // show where the rule just saved has gone
async function loadRules(){await catalog();RULES=await get('/api/v1/rules');RULE_HEALTH={};try{for(const h of await get('/api/v1/rules/health'))RULE_HEALTH[h.rule]=h}catch(e){}renderRules()}
let TPL=null;
async function toggleTpl(){const b=$('tplBox'),open=b.hidden;b.hidden=!open;$('tplBtn').setAttribute('aria-expanded',open);if(!open)return;
 if(!TPL)try{TPL=await get('/api/v1/rules/templates')}catch(e){toast(e.message,'bad');return}
 renderTpl()}
function tplKeywords(r){const ks=[];if(r.match)ks.push(LB.tr('Keywords:')+' '+r.match);if(r.module||r.mnemonic)ks.push([r.module,r.mnemonic].filter(Boolean).join('/'));if(r.events&&r.events.length){ks.push(r.events.map(id=>{const k=evKw(id);return evName(id)+(k?' ['+k+']':'')}).join('; '))}if(r.conds&&r.conds.length)ks.push(r.conds.map(c=>c.field+' '+c.op+' '+(Array.isArray(c.value)?c.value.join(','):c.value)).join(' · '));return ks.join(' | ')||'-'}
function renderTpl(){const have=new Set(RULES.map(r=>r.name));const gs=[];TPL.forEach((x,i)=>{const gn=x.vendor?'Vendor-specific':x.group;let g=gs.find(y=>y.n===gn);if(!g)gs.push(g={n:gn,a:[]});g.a.push([x,i])});
 const miss=g=>g.a.filter(([x])=>!have.has(x.rule.name)).length;gs.sort((p,q)=>miss(q)-miss(p));
 const lost=lostDefaults(RULES).length;
 $('tplBox').innerHTML=(lost?'<p class="hint">'+LBF('{1} default rules are not in the list.',lost)+' <button data-click="addDefaults">Add them all</button></p>':'')+gs.map(g=>'<h3>'+esc(g.n)+'</h3><div class="tpl-list">'+g.a.map(([x,i])=>{const on=have.has(x.rule.name),kw=tplKeywords(x.rule);
 return '<div class="tpl-row"><div class="tpl-main"><div class="tpl-top">'+(x.vendor?'<span class="tag">'+esc(x.vendor)+'</span> ':'')+'<b>'+esc(LB.tr(x.rule.name).replace(/^[^:：]+[:：] ?/,x.vendor?'':'$&'))+'</b> <span class="lv sv-'+esc(x.rule.severity)+'">'+SVN[x.rule.severity]+'</span>'+(x.default_on?' <span class="tag">Default on</span>':'')+'</div><div class="tpl-meta"><code class="tpl-kw" title="Match keywords / conditions">'+esc(kw)+'</code><span class="tpl-desc mut">'+esc(x.desc)+'</span></div></div><div class="tpl-act">'+(on?'<span class="tag">Added</span>':'<button class="btn-p" data-click="addTpl" data-arg="'+i+'">Add</button>')+'</div></div>'}).join('')+'</div>').join('')}
async function addTpl(i){const x=structuredClone(TPL[i].rule);x.enabled=true;try{await saveRules(rs=>addRule(rs,x));toast(LBF('Added: {1}',x.name))}catch(e){toast(e.message,'bad')}}
// Default rules that are gone, for whoever deleted too much.
const lostDefaults=rs=>{const have=new Set(rs.map(r=>r.name));return TPL.filter(x=>x.default_on&&!have.has(x.rule.name)).map(x=>({...structuredClone(x.rule),enabled:true}))};
async function addDefaults(){let n=0;try{await saveRules(rs=>{const add=lostDefaults(rs);n=add.length;return[...rs,...add]});toast(LBF('Added {1} rules',n))}catch(e){toast(e.message,'bad')}}
function healthCell(h){if(!h)return '<span class="mut">-</span>';
 const flag={never_matched:'<span class="hint">Never matched</span>',frequent:'<span class="txt-warn">Firing often</span>',shadow:'<span class="tag">Shadow accumulating</span>'};
 return LB.tr('Matched')+' '+h.matches_7d+' · '+LB.tr('Alerts')+' '+h.alerts_7d+(h.shadow_7d?' · '+LB.tr('Shadow')+' '+h.shadow_7d:'')+
  (h.last_match?'<br><span class="hint">'+LB.tr('Last match')+' '+t(h.last_match)+'</span>':'')+
  (h.flags&&h.flags.length?'<br>'+h.flags.map(f=>flag[f]||esc(f)).join(' '):'')}
const addRule=(rs,x)=>{if(rs.some(y=>y.name===x.name))throw new Error('A rule with this name already exists; choose another');return[...rs,x]};
const ruleAt=(rs,name)=>{const i=rs.findIndex(x=>x.name===name);if(i<0)throw new Error('This rule no longer exists: someone else deleted or renamed it');return i};
async function saveRules(change){const d=await editList('/api/v1/rules',change);
 if(Array.isArray(d))RULES=d;else{RULES=d.rules;if(d.warnings&&d.warnings.length)toast(LBF('Saved, with logic warnings: {1}',d.warnings.join('; ')),'bad')}
 loadRules()}
async function toggleRule(i,on){const{name}=RULES[i];try{await saveRules(rs=>{rs[ruleAt(rs,name)].enabled=on;return rs})}catch(e){toast(e.message,'bad');loadRules()}}
async function delRule(i){const{name}=RULES[i];if(!await confirmD(LBF('Delete rule “{1}”?',name)))return;try{await saveRules(rs=>rs.filter(x=>x.name!==name))}catch(e){toast(e.message,'bad')}}
const evText=e=>[LB.tr(e.name),e.name,e.id,LB.tr(e.hint||''),e.hint,e.keywords].join('\n').toLowerCase();
function evBoxes(q,picked,action){return CAT.groups.map(g=>{const es=CAT.events.filter(e=>e.group===g&&(!q||evText(e).includes(q)));
  return es.length?`<h3>${esc(g)}</h3>`+es.map(e=>`<label title="${esc((e.hint?LB.tr(e.hint):'')+(e.keywords?'\n'+LB.tr('Matched by:')+' '+e.keywords:''))}"><input type="checkbox" ${picked.has(e.id)?'checked':''} data-change="${action}" data-arg="${e.id}">${esc(e.name)}</label>`).join(''):''}).join('')}
function renderEv(){const q=$('r_evq').value.trim().toLowerCase();
 $('r_evsel').innerHTML=[...EVSEL].map(id=>`<span class="chip">${esc(evName(id))} <a href="#" data-click="evDel" data-arg="${id}">×</a></span>`).join('')||'<span class="hint">None selected (any event)</span>';
 $('r_evkw').innerHTML=[...EVSEL].map(id=>{const k=evKw(id);return k?'<div><b>'+esc(evName(id))+': </b><code>'+esc(k)+'</code></div>':''}).filter(Boolean).join('');
 $('r_evp').innerHTML=evBoxes(q,EVSEL,'evToggle')||'<div class="lempty">Nothing matches</div>'}
function opOpts(v){return Object.entries(CAT.ops).map(([k,n])=>`<option value="${k}" ${k===v?'selected':''}>${n}</option>`).join('')}
function addCond(c={field:'',op:'contains',value:''}){const d=document.createElement('div');d.className='crow';
 d.innerHTML=`<input class="cf" list="fieldList" placeholder="Field" value="${esc(c.field)}"><select class="co">${opOpts(c.op)}</select><input class="cv" placeholder="Value" value="${esc(c.value||'')}"><button type="button" data-click="removeParent">×</button>`;
 $('r_conds').appendChild(d)}
function stateVis(){const d=$('r_state').value==='drop';document.querySelectorAll('#dlgRule .drop-hide').forEach(e=>e.style.display=d?'none':'');refreshSummary()}
function modeVis(){const r=$('r_mode').value==='ratio';document.querySelectorAll('.m-ratio').forEach(e=>e.style.display=r?'':'none');document.querySelectorAll('.m-count').forEach(e=>e.style.display=r?'none':'')}
async function editRule(i,preset){await catalog();EDIT=i<0?null:structuredClone(RULES[i]);const x=preset||(i<0?{enabled:true,severity:'warning',count:1,window:'5m',cooldown:'0s',group_by:'host'}:RULES[i]);
 $('drTitle').textContent=i<0?'New rule':'Edit rule';$('r_err').textContent='';
 $('r_name').value=x.name||'';$('r_state').value=!x.enabled?'off':(x.mode==='shadow'||x.mode==='drop'?x.mode:'on');$('r_bt').textContent='';$('r_level').value=x.severity||'warning';
 EVSEL=new Set(x.events||[]);$('r_evq').value='';renderEv();
 $('r_conds').innerHTML='';(x.conds||[]).forEach(addCond);$('r_logic').value=x.logic||'all';
 $('r_match').value=x.match||'';$('r_exclude').value=x.exclude||'';
 $('r_module').value=x.module||'';$('r_mnemonic').value=x.mnemonic||'';$('r_sev').value=x.max_severity??'';
 $('r_hosts').value=(x.hosts||[]).join(', ');document.querySelector('details.adv').open=!!(x.match||x.exclude||x.module||x.mnemonic||x.max_severity!=null||(x.hosts&&x.hosts.length));
 $('r_window').value=x.window||'5m';$('r_count').value=x.count||1;
 $('r_mode').value=x.ratio_pct>0?'ratio':'count';$('r_pct').value=x.ratio_pct||5;$('r_rmin').value=x.ratio_min||20;
 // A rule written through the API can count several events as its base; offer that set as one more choice, so saving here keeps it.
 const base=(x.ratio_base||[]).join(',');
 $('r_base').innerHTML='<option value="">All logs in group</option>'+(base.includes(',')?`<option value="${esc(base)}">${x.ratio_base.map(b=>esc(LB.tr(evName(b)))).join(' + ')}</option>`:'')+CAT.events.map(e=>`<option value="${e.id}" >${esc(LB.tr(e.name))}</option>`).join('');
 $('r_base').value=base;modeVis();stateVis();
 $('r_group').value=x.group_by||'host';$('r_gf').value=(x.group_fields||[]).join(', ');$('r_cool').value=x.cooldown||'0s';$('r_absent').value=x.absent||'';$('r_up').checked=!!x.notify_recovery;dlgRule.showModal();refreshSummary()}
async function refreshSummary(){try{const r=ruleFromEditor();r.name=r.name||'Rule';const d=await send('POST','/api/v1/rules/summary',{rule:r});$('r_summary').textContent=d.parts.map(inWords).join(/zh|ja/.test(LB.lang)?'\uff1b':'; ')}catch(e){$('r_summary').textContent=''}}
let sumTimer=0;['input','change','click'].forEach(t=>dlgRule.addEventListener(t,()=>{clearTimeout(sumTimer);sumTimer=setTimeout(()=>{if(dlgRule.open)refreshSummary()},300)}));
// inWords puts one phrase of the description into the chosen language, see rules.Phrase.
function inWords(p){return typeof p==='string'?p:p.f?LB.tr(FIELDS[p.f]||p.f):LBF(p.t,...(p.a||[]).map(inWords))}
function ruleFromEditor(){const v=id=>$(id).value.trim(),list=id=>v(id)?v(id).split(/[,\uff0c\s]+/).filter(Boolean):undefined;
 const conds=[...document.querySelectorAll('#r_conds .crow')].map(d=>({field:d.querySelector('.cf').value.trim(),op:d.querySelector('.co').value,value:d.querySelector('.cv').value.trim()})).filter(c=>c.field);
 const r={enabled:$('r_state').value!=='off',mode:($('r_state').value==='shadow'||$('r_state').value==='drop')?$('r_state').value:undefined,severity:v('r_level'),name:v('r_name'),events:EVSEL.size?[...EVSEL]:undefined,
  conds:conds.length?conds:undefined,logic:conds.length>1?v('r_logic'):undefined,
  match:v('r_match'),exclude:v('r_exclude'),module:v('r_module'),mnemonic:v('r_mnemonic'),
  hosts:list('r_hosts'),count:+v('r_count')||1,window:v('r_window')||'5m',
  group_by:v('r_group'),group_fields:list('r_gf'),cooldown:v('r_cool')||'0s',absent:v('r_absent')||undefined,notify_recovery:$('r_up').checked||undefined};
 if(v('r_mode')==='ratio'){r.ratio_pct=+v('r_pct');r.ratio_min=+v('r_rmin')||0;if(v('r_base'))r.ratio_base=v('r_base').split(',')}
 if(v('r_sev')!=='')r.max_severity=+v('r_sev');
 return r}
async function backtestRule(){const out=$('r_bt');out.textContent='Backtesting…';
 try{const r=ruleFromEditor();r.name=r.name||'Backtest rule';
  const d=await send('POST','/api/v1/rules/backtest',{rules:[r],hours:+$('r_bt_hours').value});
  const x=(d.results||[])[0]||{matched:0,alerts:0};
  out.innerHTML=LBF('Scanned {1} logs, matched {2}, would fire {3} times',d.scanned,x.matched,x.alerts)+
   (x.first_fire?'; '+LBF('first {1}, last {2}',t(x.first_fire),t(x.last_fire)):'')+
   (d.truncated?'<br><span class="bad">'+esc(d.partial_reason||'The result is incomplete')+'</span>':'')+
   (d.warnings&&d.warnings.length?'<br><span class="bad">'+LB.tr('Logic warnings:')+' '+d.warnings.map(esc).join('; ')+'</span>':'')+
   ((x.samples||[]).length?'<br>'+LB.tr('Samples:')+' '+x.samples.map(s2=>'<code>'+esc(s2)+'</code>').join('<br>'):'')
 }catch(e){out.innerHTML='<span class="bad">'+esc(e.message)+'</span>'}}
// putRule adds r, or puts it in the place of old, the rule as it was when the editor was opened.
async function putRule(r,old){await saveRules(rs=>{if(!old)return addRule(rs,r);const i=ruleAt(rs,old.name);
  if(!same(rs[i],old))throw new Error('Someone else changed this rule while it was open here; close the editor and open it again');
  rs[i]=r;return rs});RULE_NEW=r.name}
async function saveRule(){try{await putRule(ruleFromEditor(),EDIT);dlgRule.close()}catch(e){$('r_err').textContent=e.message}}

// ---------- New rule: one window for someone who has never written one ----------
// Only "what" has to be answered: everything else starts with what suits that fault, and the lower part says what the
// rule will do before it is saved. A rule opens here again for editing, unless it has settings this window cannot show.
const COMMON=['port_down','reboot','power_fail','temp_high','bgp_down','vpn_down','loop','login_fail','optic_alarm','cpu_high','config_change'];
const RECOVERS=['port_down','bgp_down','ospf_down','isis_down']; // Logbell recognises the end of these
const byLevel=id=>/_or_above$|^emergency$/.test(id); // events that say how bad a log is, not what it is about
const isWord=c=>c.op==='contains'&&(c.field==='raw'||c.field==='message');
const simpleRule=r=>!r.mode&&!r.absent&&!(r.ratio_pct>0)&&(r.conds||[]).every(isWord)&&!(r.logic==='any'&&r.conds&&r.conds.length>1);
const durText=v=>{const s=durSec(v);return !s?String(v||''):s%60?LBF('{1} seconds',s):s%3600?LBF('{1} minutes',s/60):LBF('{1} hours',s/3600)};
let W=null,wizTimer=0,wizAsk=null;
// W: the rule being made. old: as it was saved, null for a new one; base: what this window does not ask for; ev, words,
// hosts: what was chosen; log: the log it is made from; mine: the settings the user has touched; panel: the open list.
function openRule(i){return simpleRule(RULES[i])?openWiz(RULES[i]):editRule(i)}
function ruleFromLog(id){const m=LOGS.get(id);if(m)return openWiz(null,m)}
async function openWiz(old,log){await catalog();
 const[rs,src]=await Promise.all([get('/api/v1/rules'),get('/api/v1/sources').catch(()=>[]),TPL||get('/api/v1/rules/templates').then(x=>{TPL=x}).catch(()=>{})]);
 const x=old||{};
 W={old:old?structuredClone(old):null,base:old?structuredClone(old):{enabled:true,group_by:'host'},ev:new Set(x.events),words:[...(x.conds||[])],hosts:[...(x.hosts||[])],
  names:new Set(rs.filter(r=>r.name!==x.name).flatMap(r=>[r.name,LB.tr(r.name)])),devices:[...new Set(src.map(d=>d.host||d.source))].sort(),log:null,mine:{},panel:'',named:!!old,tpl:'',seen:null};
 $('wz_title').textContent=old?'Edit rule':log?'Create rule from log':'New rule';$('wz_save').textContent=old?'Save':'Save and enable';
 $('wz_q').value='';$('wz_err').textContent='';$('wz_name').value=old?old.name:'';
 $('dlgWiz').querySelector(`[name=wz_dev][value=${W.hosts.length?'some':'all'}]`).checked=true;
 $('wz_more').open=!!old; // a new rule needs nothing from there: what it will do is said below
 wizDefaults(old);if(log)wizLog(log);wizDraw();$('dlgWiz').showModal();$('dlgWiz').querySelectorAll('form,.wz-body').forEach(e=>{e.scrollTop=0});
 if(!log&&!old)$('wz_q').focus()}

// ---- what to look for
function wizFind(){const q=$('wz_q').value.trim(),ql=q.toLowerCase(),pick=(a,text,cls)=>`<button type="button" class="pick ${cls||''}" data-click="wizAdd" data-arg="${esc(a)}" translate="no">${esc(text)}</button>`;
 const events=ids=>ids.map(id=>pick('ev:'+id,(W.ev.has(id)?'✓ ':'')+LB.tr(evName(id)),W.ev.has(id)?'on':'')).join('');let h='';
 const logs=list=>list.length?'<h4>Click a log like the one you want to hear about</h4><div class="wz-logs">'+list.map(([m,i])=>pick('log:'+i,(m.host||m.source)+'  '+m.message)).join('')+'</div>':'';
 if(q){const named=e=>(LB.tr(e.name)+'\n'+e.name).toLowerCase().includes(ql),found=CAT.events.filter(e=>evText(e).includes(ql)).sort((a,b)=>named(b)-named(a)).slice(0,8);
  const ready=(TPL||[]).map((x,i)=>[x,i]).filter(([x])=>x.rule.match&&(LB.tr(x.rule.name)+'\n'+x.rule.name).toLowerCase().includes(ql)).slice(0,4);
  const faults=found.length?'<h4>Faults Logbell recognises</h4><div class="picks">'+events(found.map(e=>e.id))+'</div>':'',words='<h4>Words in the log</h4><div class="picks">'+pick('word:',LBF('Logs that contain “{1}”',q))+'</div>';
  // A fault comes first only when its name was typed: "root" means the word, not the spanning tree that logs it too.
  h=(isLog(q)?'<div class="picks">'+pick('line:',LB.tr('Use this log line'))+'</div>':'')+(found.some(named)?faults+words:words+faults)+
   (ready.length?'<h4>Ready-made rules</h4><div class="picks">'+ready.map(([x,i])=>pick('tpl:'+i,LB.tr(x.rule.name))).join('')+'</div>':'');
  h=h.replace('class="pick ','class="pick first ')} // what Enter takes
 else if(W.panel==='all')h='<div class="evp">'+evBoxes('',W.ev,'wizTog')+'</div>';
 // What arrived comes first; the common faults are folded away as long as there is a log to click.
 else if(!W.chosen){const common='<div class="picks wz-faults">'+events(COMMON)+'</div>';
  h=!W.recent?'<p class="hint">Loading…</p>':W.recent.length?logs(W.recent.map((m,i)=>[m,i]))+'<details class="wz-common"><summary>Or pick a common fault</summary>'+common+'</details>':'<h4>Or pick a common fault</h4>'+common}
 if(q){const hit=(W.recent||[]).map((m,i)=>[m,i]).filter(([m])=>((m.host||m.source)+' '+m.message).toLowerCase().includes(ql));h+=logs(hit)}
 $('wz_q').placeholder=LB.tr(W.chosen?'Add another fault, or words the log must also contain (optional)':'Search a fault, or type words from a log: port, power, login failed…');
 $('wz_res').innerHTML=h;$('wz_all').setAttribute('aria-expanded',!q&&W.panel==='all');$('wz_all').classList.toggle('on',!q&&W.panel==='all')}
function wizPanel(k){W.panel=W.panel===k&&!$('wz_q').value?'':k;$('wz_q').value='';wizFind()}
// The logs to start from, fetched once per window: one of each kind, because numbers, addresses and names of ports differ in logs that say the same.
async function wizRecent(){const w=W;if(w.recent||w.loading)return;w.loading=true;const seen=new Set();
 const rows=await get('/api/v1/logs?limit=500').catch(()=>[]);
 w.recent=(rows||[]).filter(m=>{const k=logKind(m);return m.message&&!seen.has(k)&&seen.add(k)}).slice(0,12);
 if(w===W&&!w.log)wizFind()}
const isLog=q=>/^<\d{1,3}>|%[\w-]+-\d-\w+/.test(q)||q.length>60&&q.split(/\s+/).length>6;
async function wizAdd(a){const i=a.indexOf(':'),kind=a.slice(0,i),v=a.slice(i+1),q=$('wz_q').value.trim();
 if(kind==='ev')wizEvent(v,!W.ev.has(v));
 else if(kind==='log')wizLog(W.recent[v]);
 else if(kind==='line')return wizLine(q);
 else if(kind==='tpl'){const r=structuredClone(TPL[v].rule);W.base={...r,enabled:true};W.tpl=r.name;W.ev.clear();W.words=[];wizDefaults(r)}
 else if(!W.words.some(c=>c.value.toLowerCase()===q.toLowerCase()))W.words.push({field:'raw',op:'contains',value:q});
 $('wz_q').value='';W.panel='';wizDraw()}
async function wizLine(line){try{const m=await send('POST','/api/v1/rules/suggest',{line});if(m.host===m.source)m.host=m.source=''; // the line names no device
  $('wz_q').value='';wizLog(m);wizDraw()}catch(e){$('wz_err').textContent=e.message}}
function wizEvent(id,on){on?W.ev.add(id):W.ev.delete(id);if(!W.old)wizDefaults();wizDraw()}
// wizDrop takes one chosen condition out again.
function wizDrop(a){const i=a.indexOf(':'),kind=a.slice(0,i),v=a.slice(i+1);
 if(kind==='ev')return wizEvent(v,false);
 if(kind==='picked')wizRuns()[+v].of.forEach(k=>W.log.on.delete(k));else if(kind==='word')W.words.splice(+v,1);else if(kind==='host')W.hosts.splice(+v,1);else v.split(',').forEach(k=>delete W.base[k]);
 wizDraw()}

// ---- a log to start from: what kind it is, and its words to click on
function wizLog(m){W.words=[];W.ev=new Set((m.events||[]).filter(e=>!byLevel(e)).slice(0,1));W.base={enabled:true,group_by:'host'};W.tpl='';
 const words=[...m.message.matchAll(/\S+/g)].slice(0,80).map(x=>{const core=x[0].replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}]+$/gu,'');
  return{text:x[0],core,from:x.index+Math.max(0,x[0].indexOf(core)),varies:/\d/.test(core)}});
 W.log={m,words,on:new Set()};
 if(!W.ev.size&&m.mnemonic){W.base.module=m.module;W.base.mnemonic=m.mnemonic}
 else if(!W.ev.size){let best=[],run=[];words.forEach((w,i)=>{if(w.varies||!w.core)run=[];else if(run.length<5)run.push(i);if(run.length>best.length)best=[...run]});W.log.on=new Set(best)}
 const h=m.host||m.source;if(h&&!W.hosts.length)W.hosts=[h];wizDefaults()}
// wizPhrases puts words that stand next to each other in the log back together.
function wizRuns(){const{words,on}=W.log,out=[];let last=-2;
 [...on].sort((a,b)=>a-b).filter(i=>words[i].core).forEach(i=>{const w=words[i],end=w.from+w.core.length;if(i===last+1){const r=out[out.length-1];r.end=end;r.of.push(i)}else out.push({from:w.from,end,of:[i]});last=i});
 return out}
const wizPhrases=()=>wizRuns().map(p=>W.log.m.message.slice(p.from,p.end));
function wizUnlog(){W.log=null;W.ev.clear();W.words=[];W.base={enabled:true,group_by:'host'};wizDefaults();wizDraw();$('wz_q').focus()}

// ---- the settings, and what they start with
// wizDefaults fills in the settings of r, or for a new rule those of the built-in rule for the chosen fault. What the user has set stays.
function wizDefaults(r){const id=[...W.ev][0],known=!r&&id&&id!=='port_up'&&(TPL||[]).find(x=>(x.rule.events||[]).includes(id));
 if(known){W.base.group_by=known.rule.group_by||'host';W.base.group_fields=known.rule.group_fields}else if(!r)delete W.base.group_fields;
 const x=r||(known?known.rule:{severity:/_up$|_ok$/.test(id||'')?'info':'warning'}),mine=W.mine,n=x.count||1,window=durSec(x.window)?x.window:'5m';
 if(!mine.severity)$('dlgWiz').querySelector(`[name=wz_lv][value=${x.severity||'warning'}]`).checked=true;
 const fill=(el,opts,v,text)=>{if(!opts.includes(v))opts.push(v);el.innerHTML=opts.map(o=>`<option value="${esc(o)}">${esc(text(o))}</option>`).join('');el.value=v};
 if(!mine.count)fill($('wz_cnt'),[n>1?'1/5m':'1/'+window,'3/5m','5/10m'],n+'/'+window,o=>{const[c,w]=o.split('/');return c==='1'?LB.tr('Right away, the first time'):LBF('{1} times within {2}',c,durText(w))});
 if(!mine.cooldown)fill($('wz_cool'),['0s','5m','10m','30m','1h'],durSec(x.cooldown)?x.cooldown:'0s',o=>o==='0s'?LB.tr('Notify every time'):LBF('Notify at most once every {1}',durText(o)));
 if(!mine.up)$('wz_up').checked=!!x.notify_recovery}
function wizSet(k){W.mine[k]=true;wizDraw()}
function wizNamed(){W.named=!!$('wz_name').value.trim()}
const wizSome=()=>$('dlgWiz').querySelector('[name=wz_dev][value=some]').checked;
function wizDev(){wizDraw()}
function wizHost(){const h=$('wz_host').value;if(h&&!W.hosts.includes(h))W.hosts.push(h);wizDraw()}
function wizRule(){const[count,window]=$('wz_cnt').value.split('/'),conds=W.log?wizPhrases().map(value=>({field:'raw',op:'contains',value})):W.words;
 return{...W.base,severity:$('dlgWiz').querySelector('[name=wz_lv]:checked').value,name:$('wz_name').value.trim(),count:+count,window,cooldown:$('wz_cool').value,
  events:W.ev.size?[...W.ev]:undefined,conds:conds.length?conds:undefined,logic:undefined,hosts:wizSome()&&W.hosts.length?[...W.hosts]:undefined,
  notify_recovery:!$('wz_upl').hidden&&$('wz_up').checked||undefined}}
const wizEmpty=r=>!(r.events||r.conds||r.match||r.module||r.mnemonic||r.max_severity!=null);

// ---- drawing
// wizWhat names the conditions; each is [what to drop, text].
function wizWhat(r){const out=(r.events||[]).map(id=>['ev:'+id,LB.tr(evName(id))]);
 if(r.match)out.push(['base:match',W.tpl?LB.tr(W.tpl):LBF('text matches regex {1}',r.match)]);
 if(r.module||r.mnemonic)out.push(['base:module,mnemonic',LBF('log type {1}',[r.module,r.mnemonic].filter(Boolean).join('/'))]);
 (r.conds||[]).forEach((c,i)=>out.push([(W.log?'picked:':'word:')+i,LBF('“{1}”',c.value),c.value]));
 if(r.max_severity!=null)out.push(['base:max_severity',LBF('{1} and above',LB.tr(LVN[SEV[r.max_severity]]))]);
 if(r.exclude)out.push(['base:exclude',LBF('excluding logs that match {1}',r.exclude)]);
 return out}
const wizChip=([a,text])=>`<span class="chip" translate="no">${esc(text)}<button type="button" class="chip-x" data-click="wizDrop" data-arg="${esc(a)}" aria-label="${esc(LBF('Remove {1}',text))}">×</button></span>`;
function wizDraw(){const some=wizSome();
 $('wz_upl').hidden=!([...W.ev].some(e=>RECOVERS.includes(e))||W.base.notify_recovery);
 $('wz_devs').hidden=!some;$('wz_hosts').innerHTML=W.hosts.map((h,i)=>wizChip(['host:'+i,h])).join('');
 $('wz_host').innerHTML='<option value="">Add a device…</option>'+W.devices.filter(d=>!W.hosts.includes(d)).map(d=>`<option translate="no">${esc(d)}</option>`).join('');
 const r=wizRule(),what=wizWhat(r);
 $('wz_sel').innerHTML=what.filter(([a])=>a).map(wizChip).join('');
 W.chosen=what.length>0;$('wz_find').hidden=!!W.log;$('wz_log').hidden=!W.log;
 if(W.log){const{m,words,on}=W.log;
  const dev=m.host||m.source,type=[m.module,m.mnemonic].filter(Boolean).join(' / '),tok=(change,checked,text)=>`<label class="kwc tok"><input type="checkbox" ${checked?'checked':''} data-change="${change}">${esc(text)}</label> `;
  $('wz_log').innerHTML='<p class="hint">Click anything in the line: the words that matter, the device, the type of log. Grey words contain digits and usually differ each time.</p><div class="wz-line" translate="no">'+(dev?tok('wizDevTok',wizSome()&&W.hosts.includes(dev),dev):'')+(type?tok('wizTypeTok',!!(W.base.module||W.base.mnemonic),type):'')+
   words.map((w,i)=>w.core?`<label class="kwc${w.varies?' var':''}"><input type="checkbox" ${on.has(i)?'checked':''} data-change="wizWord" data-arg="${i}">${esc(w.text)}</label>`:esc(w.text)).join(' ')+'</div>'+
   (W.old?'':'<div class="wz-tabs"><button type="button" data-click="wizUnlog">Choose something else</button></div>')}
 else{wizRecent();wizFind()}
 if(!W.named){const list=what.map(x=>x[2]||x[1]),n=(list.length>2?LBF('{1} and more',list.slice(0,2).join(', ')):list.join(', ')).slice(0,60)+(r.hosts?' · '+r.hosts[0]+(r.hosts.length>1?'…':''):'');
  let name=n.slice(0,76);for(let i=2;n&&W.names.has(name);i++)name=n.slice(0,76)+' '+i;$('wz_name').value=name}
 $('wz_err').textContent='';wizSee()}

// ---- what the rule will do
// Any one of the faults is enough, everything else has to be true as well.
function wizJoin(r,what){const texts=what.map(x=>x[1]),n=(r.events||[]).length,all=[];
 if(n)all.push(texts.slice(0,n).reduce((a,b)=>LBF('{1} or {2}',a,b)));return[...all,...texts.slice(n)].reduce((a,b)=>LBF('{1}, and {2}',a,b))}
function wizSay(r,what){const s=[LBF('Watches {1}: {2}.',r.hosts?' '+r.hosts.join(', '):LB.tr('all devices'),wizJoin(r,what))],cool=durSec(r.cooldown);
 if(r.count>1){s.push(LBF('Notifies when it happens {1} times within {2}.',r.count,durText(r.window)));if(cool)s.push(LBF('Then the same problem stays quiet for {1}.',durText(r.cooldown)))}
 else s.push(cool?LBF('Notifies at most once every {1} for the same problem.',durText(r.cooldown)):LB.tr('Notifies every time.'));
 if(r.notify_recovery)s.push(LB.tr('Notifies again when it is over.'));
 return s.join(/zh|ja/.test(LB.lang)?'':' ')}
function wizSee(){clearTimeout(wizTimer);if(wizAsk)wizAsk.abort();const r=wizRule(),what=wizWhat(r);
 if(wizEmpty(r)){W.seen=null;$('wz_see').innerHTML='<p class="hint">Choose a fault or type some words, and this says what the rule will do.</p>';return}
 W.say=wizSay(r,what);wizTell(true);wizTimer=setTimeout(()=>wizCheck(r),300)}
async function wizCheck(r){const w=W,ask=wizAsk=new AbortController();
 try{w.seen=(await call('POST','/api/v1/rules/preview',{rule:r,editing:w.old?w.old.name:''},null,ask.signal)).d;if(w===W&&ask===wizAsk)wizTell(false)}
 catch(e){if(e.name!=='AbortError'&&w===W)$('wz_see').innerHTML='<p class="bad">'+esc(e.message)+'</p>'}}
function wizTell(busy){const p=W.seen,warn=(text,act,arg,label)=>`<div class="wz-warn"><span translate="no">${esc(text)}</span>${act?`<button type="button" data-click="${act}" data-arg="${esc(arg)}" translate="no">${esc(label)}</button>`:''}</div>`;
 const sv=$('dlgWiz').querySelector('[name=wz_lv]:checked').value;
 let h='<p translate="no"><span class="lv sv-'+esc(sv)+'">'+esc(LB.tr(SVN[sv]))+'</span> '+esc(W.say)+'</p>';
 if(p){const none=W.ev.size||W.base.match?LB.tr('It did not happen. The rule waits for it.'):LB.tr('No log looks like this. Check the words, or pick a recent log.');
  h+='<p class="'+(busy?'busy':'')+'"><b>'+(p.hours===1?'Last 1 hour':'Last 24 hours')+'</b> <span translate="no">'+esc(p.matched?LBF('{1} alerts from {2} logs',p.alerts,p.matched):none)+(p.partial?' '+esc(LB.tr('Many logs arrive here, so only a part of them was checked.')):'')+'</span></p>';
  if(p.samples.length&&!W.log)h+='<details'+(W.open?' open':'')+'><summary>Show examples</summary>'+p.samples.map(s=>'<code>'+esc(s)+'</code>').join('')+'</details>';
  const same=(p.covered_by||[]).map((c,i)=>[c,i]).sort((a,b)=>b[0].enabled-a[0].enabled)[0];
  if(same){const n=LB.tr(same[0].name);h+=same[0].enabled?warn(LBF('Rule “{1}” already reports this. You would be notified twice.',n),'wizOther',same[1],LB.tr('Open that rule')):warn(LBF('Rule “{1}” does this already, but it is switched off.',n),'wizOther',same[1],LB.tr('Switch it on'))}
  else if(p.often)h+=p.calmer?warn(LBF('That is a lot. At most once every {1}, it would be {2}.',durText(p.calmer.cooldown),p.calmer.alerts),'wizCalm',p.calmer.cooldown,LBF('Limit to once every {1}',durText(p.calmer.cooldown))):warn(LB.tr('That is a lot. Add a word or choose devices to narrow it down.'));
  if(p.no_channel)h+=warn(LB.tr('No notification channel is switched on yet: alerts only show here in the console.'))}
 $('wz_see').innerHTML=h;const d=$('wz_see').querySelector('details');if(d)d.ontoggle=()=>{W.open=d.open}}
function wizCalm(v){W.mine.cooldown=true;$('wz_cool').value=v;wizDraw()}
// wizOther goes to the saved rule that does the same: switched on when it was off, opened otherwise.
async function wizOther(i){const c=W.seen.covered_by[i];
 try{if(!c.enabled)await saveRules(rs=>{rs[ruleAt(rs,c.name)].enabled=true;return rs});
  $('dlgWiz').close();RULE_NEW=c.name;location.hash='#rules';await loadRules();
  if(c.enabled)openRule(RULES.findIndex(x=>x.name===c.name));else toast(LBF('Rule “{1}” is on',LB.tr(c.name)))}catch(e){$('wz_err').textContent=e.message}}

async function wizSave(){const err=$('wz_err'),q=$('wz_q').value.trim();
 if(q&&!W.log){await wizAdd(isLog(q)?'line:':'word:');err.textContent=LBF('“{1}” was added. Check what the rule will do, then save.',q.slice(0,60));return}
 const r=wizRule();
 if(wizEmpty(r)){err.textContent='Choose a fault or type some words first';if(!W.log)$('wz_q').focus();return}
 if(wizSome()&&!r.hosts){$('wz_more').open=true;err.textContent='Choose at least one device, or switch to all devices';$('wz_host').focus();return}
 if(!r.name){$('wz_more').open=true;err.textContent='Enter a name';$('wz_name').focus();return}
 try{await putRule(r,W.old);$('dlgWiz').close();toast(r.enabled?'Rule saved and enabled':'Saved')}catch(e){err.textContent=e.message}}
// The full editor goes on with everything chosen here.
async function wizAdv(){const r=wizRule(),old=W.old;$('dlgWiz').close();location.hash='#rules';await editRule(-1,r);
 if(old){EDIT=old;$('drTitle').textContent='Edit rule'}}
$('wz_q').addEventListener('keydown',e=>{if(e.key!=='Enter'||e.isComposing||e.keyCode===229)return;e.preventDefault(); // an input method uses Enter to finish a word
 const b=$('wz_q').value.trim()&&$('wz_res').querySelector('.pick');if(b)b.click()});
$('wz_q').addEventListener('paste',e=>{const s=(e.clipboardData.getData('text')||'').trim().split('\n')[0];if(isLog(s)){e.preventDefault();wizLine(s)}});
$('dlgWiz').addEventListener('cancel',async e=>{const r=wizRule();if(W.old?same({...W.old},JSON.parse(JSON.stringify({...W.old,...r}))):wizEmpty(r))return;
 e.preventDefault();if(await confirmD('Close without saving the rule?'))$('dlgWiz').close()});
$('dlgWiz').addEventListener('close',()=>{clearTimeout(wizTimer);if(wizAsk)wizAsk.abort()});

async function tryLine(){await catalog();try{const d=await send('POST','/api/v1/rules/test',{line:$('tline').value});const m=d.parsed;
 const f=Object.entries(m.fields||{}).map(([k,v])=>`<code>${esc(FIELDS[k]?k+' ('+LB.tr(FIELDS[k])+')':k)}=${esc(v)}</code>`).join(' ');
 $('tres').innerHTML=`${LB.tr('Parsed: device')} <b>${esc(m.host||'-')}</b>, ${LB.tr('level')} ${lv(m.level)}, ${LB.tr('format')} ${esc(m.vendor||'-')}${m.known?'':' <span class="bad"> '+LB.tr('(unrecognised format)')+'</span>'}, ${LB.tr('module')} ${esc(m.module||'-')}, ${LB.tr('mnemonic')} ${esc(m.mnemonic||'-')}<br>${LB.tr('Message:')} ${esc(m.message)}<br>`+
 `${LB.tr('Events:')} ${(m.events||[]).map(e=>'<span class="chip">'+esc(evName(e))+'</span>').join(' ')||'<span class="mut">none</span>'}<br>`+(f?LB.tr('Fields:')+' '+f+'<br>':'')+
 (d.hits&&d.hits.length?'<span class="ok">'+LB.tr('Matching rules:')+' '+d.hits.map(esc).join(', ')+'</span>':'<span class="bad">No rule matches</span>')+
 (d.warnings&&d.warnings.length?'<br><span class="bad">'+LB.tr('Logic warnings:')+' '+d.warnings.map(esc).join('; ')+'</span>':'')+'<br><span class="hint">Only conditions are checked here; counts, ratios and cooldowns apply at runtime. Disabled rules are listed too.</span>'}catch(e){$('tres').innerHTML='<span class="bad">'+esc(e.message)+'</span>'}}

// ---------- Notification channels ----------
let TARGETS=[],EDIT_T=null,NTYPES=null,NTYPES_P=null;const TN={dingtalk:'DingTalk',feishu:'Feishu',wecom:'WeCom',webhook:'Webhook',mail:'Email (local)',smtp:'Email (SMTP)'};
async function loadTargets(){loadNtypes();loadDigest();dlStart();TARGETS=await get('/api/v1/notify');
 $('ntTbl').innerHTML=TARGETS.length?'<tr><th style="width:50px">Enabled</th><th>Name</th><th>Type</th><th>Address</th><th>Delivery</th><th style="width:110px"></th></tr>'+
 TARGETS.map((x,i)=>`<tr class="${x.enabled?'':'row-off'}"><td><input type="checkbox" ${x.enabled?'checked':''} data-change="toggleT" data-arg="${i}" data-checked></td><td class="main">${esc(x.name)}${x.mode==='shadow'?' <span class="tag">Shadow</span>':''}</td><td>${TN[x.type]||esc(x.type)}</td>
 <td class="raw">${esc(ntAddr(x))}</td><td><div id="nts${i}">${ntState(x.status,i)}</div></td><td><button data-click="editTarget" data-arg="${i}">Edit</button> <button class="btn-d mg" data-click="delT" data-arg="${i}">Delete</button></td></tr>`).join('')
 :'<tr><td class="mut">No notification channels yet. Alerts only show in the console; click “Add channel” to configure DingTalk / Feishu / WeCom / Telegram / Slack / email and more.</td></tr>'}
function ntAddr(x){if(x.url)return x.url.replace(/(token|key)=([^&]{4})[^&]*/i,'$1=$2****');const p=x.params||{};return Object.keys(p).filter(k=>!/token|key|secret|url|spt/i.test(k)).map(k=>p[k]).join(' · ').slice(0,80)}
// What became of the messages, as far as the delivery log goes back: whoever opens this page wants to know whether alerts arrive.
function ntState(s,i){if(!s||!(s.sent||s.failed))return '<span class="hint">Nothing sent yet</span>';
 const n='<span class="hint">'+LBF('{1} delivered, {2} failed',s.sent,s.failed)+'</span> <button class="lnk" data-click="dlOfChannel" data-arg="'+i+'">Show</button>',err=s.last_error?'<br><span class="hint" translate="no">'+esc(s.last_error)+'</span>':'';
 if(s.down)return '<span class="bad">Not delivering</span> '+n+err;
 const ok=new Date(s.last_ok||0),bad=new Date(s.last_fail||0);
 return bad>ok?'<span class="txt-warn">Last message failed</span> '+n+err:'<span class="ok">Normal</span> '+n+'<br><span class="hint">'+LB.tr('Last delivered')+' '+ago(s.last_ok)+'</span>'}
// The state of the channels moves on while the page is open. The list itself is drawn anew only when it was changed.
async function ntLive(){const ts=await get('/api/v1/notify');if(!same(ts.map(bare),TARGETS.map(bare))){if(!$('dlgNt').open)loadTargets();return}
 ts.forEach((x,i)=>{const c=$('nts'+i);if(!c||same(x.status,TARGETS[i].status))return;c.innerHTML=ntState(x.status,i)});TARGETS=ts}
const bare=({status,...t})=>t; // a channel without its delivery status, as it is saved
async function saveTargets(change){TARGETS=await editList('/api/v1/notify',ts=>change(ts.map(bare)));loadTargets()}
// Channel names may repeat, so a channel is found again by its whole content.
const targetAt=(ts,x)=>{const i=ts.findIndex(y=>same(y,bare(x)));if(i<0)throw new Error('Someone else changed this channel in the meantime; reload the page and try again');return i};
async function toggleT(i,on){const x=TARGETS[i];try{await saveTargets(ts=>{ts[targetAt(ts,x)].enabled=on;return ts})}catch(e){toast(e.message,'bad');loadTargets()}}
async function delT(i){const x=TARGETS[i];if(!await confirmD(LBF('Delete channel “{1}”?',x.name)))return;try{await saveTargets(ts=>{ts.splice(targetAt(ts,x),1);return ts})}catch(e){toast(e.message,'bad');loadTargets()}}
// The type catalogue ships with the page (/notify-types.js, generated from the same
// registry as the API), so the type menu and every channel's fields are there on first
// click. The API copy is only a refresh fallback if that script did not load.
function ntSetCatalog(r){NTYPES={groups:r.groups,list:r.types,by:{}};
 for(const t of r.types){NTYPES.by[t.id]=t;TN[t.id]=t.name}
 ntRenderTypes()}
function ntRenderTypes(){if(!NTYPES)return;const cur=$('n_type').value,q=($('n_search').value||'').trim().toLowerCase();
 const hit=t=>t.id===cur||!q||(t.name+' '+t.id).toLowerCase().includes(q);
 $('n_type').innerHTML=NTYPES.groups.map(g=>{const ts=NTYPES.list.filter(t=>t.group===g[0]&&hit(t));
  return ts.length?`<optgroup label="${esc(LB.tr(g[1]))}">`+ts.map(t=>`<option value="${esc(t.id)}">${esc(t.name)}</option>`).join('')+'</optgroup>':''}).join('')
  ||`<option value="${esc(cur)}">${esc(TN[cur]||cur)}</option>`;
 if(cur)$('n_type').value=cur}
function ntSearch(){ntRenderTypes()}
if(window.NTYPES_CATALOG)ntSetCatalog(window.NTYPES_CATALOG);
function loadNtypes(){if(NTYPES)return Promise.resolve(true);if(NTYPES_P)return NTYPES_P;
 NTYPES_P=(async()=>{try{ntSetCatalog(await get('/api/v1/notify/types'));return true}
  catch(e){return false}finally{NTYPES_P=null}})();
 return NTYPES_P}
const isLegacy=ty=>!NTYPES||!NTYPES.by[ty]||NTYPES.by[ty].legacy;
function ntType(){const ty=$('n_type').value,t=NTYPES&&NTYPES.by[ty],dyn=!!(t&&t.fields&&t.fields.length);
 $('n_dyn').hidden=!dyn;$('n_smtp').hidden=true;
 for(const id of['n_urllbl','n_url','n_seclbl','n_secret'])$(id).hidden=dyn;
 if(dyn){ntFields(ty);return}
 const m=ty==='mail'||ty==='smtp';$('n_smtp').hidden=ty!=='smtp';
 $('n_urllbl').textContent=m?(ty==='smtp'?'Recipients (full email addresses, comma-separated)':'Recipients (email addresses or local user names, comma-separated)'):'Webhook URL *';
 $('n_url').placeholder=m?'ops@example.com, noc@example.com':'https://oapi.dingtalk.com/robot/send?access_token=…';
 $('n_seclbl').textContent=ty==='smtp'?'Sign-in password':'Signing secret';$('n_secret').type='password';$('n_secret').placeholder=ty==='smtp'?'Leave empty without a sign-in account':'Fill in if signing is enabled on DingTalk / Feishu (optional)'}
let ntVals={},NT_OPENED=0;
function ntBodyType(){Object.assign(ntVals,ntCollect());ntFields($('n_type').value)}
function ntExample(a,el){const t=NTYPES.by[$('n_type').value],f=(t.fields||[]).find(x=>x.examples);if(!f||el.value==='')return;const cur=$('np_'+f.key);cur.value=f.examples[+el.value].body;el.value=''}
function ntFields(ty){const t=NTYPES.by[ty],custom=(ntVals.body_type||'json')==='custom';
 $('n_dyn').innerHTML=(t.fields||[]).filter(f=>custom||(f.key!=='body'&&f.key!=='content-type')).map(f=>{const id='np_'+f.key,v=ntVals[f.key]??f.default??'';
  const lbl=`<label for="${id}">${esc(LB.tr(f.label))}${f.required?' *':''}</label>`;
  const hint=f.help?`<div class="hint" style="grid-column:2">${esc(f.help)}</div>`:'';
  if(f.options&&f.options.length)return lbl+`<select id="${id}" data-np="${esc(f.key)}"${f.key==='body_type'?' data-change="ntBodyType"':''}>`+f.options.map((o,i)=>`<option value="${esc(o)}"${o===v?' selected':''}>${esc(LB.tr((f.option_names||[])[i]||o))}</option>`).join('')+'</select>'+hint;
  if(f.key==='headers'||f.key==='body')return lbl+(f.examples?`<select data-change="ntExample" style="grid-column:2"><option value="">Fill in an example for the receiving API…</option>`+f.examples.map((e,i)=>`<option value="${i}" >${esc(LB.tr(e.name))}</option>`).join('')+'</select>':'')+`<textarea id="${id}" data-np="${esc(f.key)}" style="grid-column:2" rows="${f.key==='body'?5:2}" placeholder="${esc(f.placeholder||'')}">${esc(v)}</textarea>`+hint;
  return lbl+`<input id="${id}" data-np="${esc(f.key)}" type="${f.secret?'password':'text'}" autocomplete="off" value="${esc(v)}" placeholder="${esc(f.placeholder||'')}">`+hint}).join('')}
function ntCollect(){const p={};for(const e of $('n_dyn').querySelectorAll('[data-np]')){const v=e.value.trim();if(v)p[e.dataset.np]=v}return p}
function editTarget(i){EDIT_T=i<0?null:TARGETS[i];const opened=++NT_OPENED,x=i<0?{enabled:true,type:'dingtalk'}:TARGETS[i];$('n_err').textContent='';$('n_search').value='';ntVals={...(x.params||{}),url:x.url||'',secret:x.secret||'',server:x.server||'',tls:x.tls||'',from:x.from||'',user:x.user||''};ntRenderTypes();
 $('n_name').value=x.name||'';$('n_enabled').checked=!!x.enabled;
 if(![...$('n_type').options].some(o=>o.value===x.type))$('n_type').innerHTML=`<option value="${esc(x.type)}">${esc(TN[x.type]||x.type)}</option>`;
 $('n_type').value=x.type;$('n_url').value=x.url||'';$('n_secret').value=x.secret||'';$('n_server').value=x.server||'';$('n_tls').value=x.tls||'starttls';$('n_from').value=x.from||'';$('n_user').value=x.user||'';ntType();
 if(!dlgNt.open)dlgNt.showModal();
 // Fill in the full type list and dynamic fields when the catalogue arrives; if it fails, say so
 // in the dialog instead of leaving the click looking dead. The legacy fields above stay usable.
 loadNtypes().then(ok=>{if(!dlgNt.open||opened!==NT_OPENED)return;
  if(!ok){$('n_err').innerHTML='<span class="bad">Channel type list failed to load; only the common channels can be added right now. Check the network, close and retry.</span>';return}
  if($('n_type').value===x.type)ntType()})}
const formT=()=>{const ty=$('n_type').value,base={enabled:$('n_enabled').checked,name:$('n_name').value.trim()||TN[ty],type:ty};
 if(!isLegacy(ty))return{...base,params:ntCollect()};
 const t=NTYPES&&NTYPES.by[ty];
 if(t&&t.fields&&t.fields.length){const p=ntCollect(),params={};
  for(const k of['at','headers','method','body_type','content-type','body','success-match','proxy','ca-file','insecure'])if(p[k])params[k]=p[k];
  return{...base,url:p.url||'',secret:p.secret||'',params,...(ty==='smtp'?{server:p.server||'',tls:p.tls||'starttls',from:p.from||'',user:p.user||''}:{})}}
 return{...base,url:$('n_url').value.trim(),secret:$('n_secret').value.trim(),...(ty==='smtp'?{server:$('n_server').value.trim(),tls:$('n_tls').value,from:$('n_from').value.trim(),user:$('n_user').value.trim()}:{})}};
async function testTarget(){const b=$('n_test');b.disabled=true;$('n_err').innerHTML='Sending…';
 try{await send('POST','/api/v1/notify/test',formT());$('n_err').innerHTML='<span class="ok">Test message sent; check the destination</span>'}
 catch(e){$('n_err').innerHTML='<span class="bad">'+LB.tr('Test send failed:')+' '+esc(e.message)+'</span>'}finally{b.disabled=false}}
async function saveTarget(){const x=formT(),old=EDIT_T;
 try{await saveTargets(ts=>{if(old)ts[targetAt(ts,old)]=x;else ts.push(x);return ts});dlgNt.close()}catch(e){$('n_err').innerHTML='<span class="bad">'+esc(e.message)+'</span>'}}

// ---------- Delivery log: the notifications sent, the alerts folded into each, and how every channel took it ----------
const DL={items:[],waiting:[],due:{},rows:[],open:'',al:[],alEnd:true,alQ:'',seen:0,texts:null,end:true,html:'',seq:0,busy:0,at:0,cost:0,names:0,timer:0},DLPAGE=50,DLAL=100;
const DLS={ok:['Delivered','✓','ok'],failed:['Not delivered','✕','bad'],stopped:['Cut off','✕','bad'],retrying:['Trying again','↻','warn'],sending:['Being sent','…','busy'],waiting:['Waiting','…','busy']};
const dlKey=p=>p.id?'#'+p.id:p.group,dlName=c=>c.name||TN[c.type]||c.type,dlOn=()=>location.hash==='#notify'&&!document.hidden;
const dlWords=()=>$('dl_q').value.trim().split(/\s+/).filter(Boolean);
function dlStart(){if(!DL.timer)DL.timer=setInterval(dlTick,1000);dlLoad()}
// The countdown runs every second; the list follows quickly, unless the search is one that takes long.
function dlTick(){if(!dlOn())return;dlCount();
 if(!DL.busy&&Date.now()-DL.at>=Math.max(2000,DL.cost*10)){dlLoad();ntLive().catch(()=>{})}}
function dlCount(){for(const e of $('dlList').querySelectorAll('[data-due]'))e.textContent=LBF('in {1} s',Math.max(0,Math.ceil((DL.due[DL.rows[+e.dataset.due].group]-Date.now())/1000)))}
async function dlLoad(more){const seq=++DL.seq,p=new URLSearchParams({limit:DLPAGE});DL.busy++;DL.at=Date.now();$('dlClear').hidden=true;
 for(const[k,id]of[['q','dl_q'],['host','dl_host'],['rule','dl_rule'],['channel','dl_ch'],['state','dl_st']]){const v=$(id).value.trim();if(v){p.set(k,v);$('dlClear').hidden=false}}
 if(more)p.set('before',DL.items[DL.items.length-1].id);else if(Date.now()-DL.names>30000)p.set('names',1);
 try{const t0=Date.now(),d=await get('/api/v1/notify/log?'+p);DL.cost=Date.now()-t0;if(seq!==DL.seq)return;
  const last=d.items.length?d.items[d.items.length-1].id:0,full=d.items.length===DLPAGE;
  if(more){DL.items.push(...d.items);DL.end=!full}
  else{const old=full&&DL.items.length&&DL.items[0].id>=last?DL.items.filter(x=>x.id<last):[]; // pages loaded before stay, unless there is a gap by now
   if(!old.length)DL.end=!full;DL.items=d.items.concat(old);DL.waiting=d.waiting;DL.due=Object.fromEntries(d.waiting.map(w=>[w.group,Date.now()+w.send_in_ms]));
   if(d.names){DL.names=Date.now();dlNames('dl_host',d.names.hosts,1);dlNames('dl_rule',d.names.rules);dlNames('dl_ch',d.names.channels,1)}
   $('dlMsg').textContent=d.waiting_count>d.waiting.length?LBF('{1} more are waiting to be sent',d.waiting_count-d.waiting.length):''}
  dlRender()
 }catch(e){if(seq===DL.seq&&!e.offline)$('dlMsg').textContent=e.message}finally{DL.busy--}}
// dlNames fills a menu with what the log holds; what is chosen stays, even when the log has nothing of it.
function dlNames(id,names,raw){const s=$(id),v=s.value,all=v&&!names.includes(v)?[v,...names]:names,h=all.map(n=>`<option value="${esc(n)}"${raw?' translate="no"':''}>${esc(n)}</option>`).join('');
 if(s.dataset.h===h)return;s.dataset.h=h;while(s.options.length>1)s.remove(1);s.insertAdjacentHTML('beforeend',h);s.value=v}
let dlTimer=0;
function dlTyped(){clearTimeout(dlTimer);dlTimer=setTimeout(dlFilter,300)}
function dlFilter(){DL.items=[];DL.end=true;dlLoad()}
function dlClear(){for(const id of['dl_q','dl_host','dl_rule','dl_ch','dl_st'])$(id).value='';dlFilter()}
function dlMore(){if(!DL.busy)dlLoad(true)}
function dlOnly(id,v){const s=$(id);if(![...s.options].some(o=>o.value===v))s.add(new Option(v,v));s.value=v;dlFilter();$('dlCard').scrollIntoView({block:'start'})}
function dlOfChannel(i){$('dl_st').value='';dlOnly('dl_ch',TARGETS[i].name)}
const dlHost=p=>p.host||p.addr;
// dlShort leaves out what the names have in common: "Gi1/0/8, 9, 10".
function dlShort(ts){let n=0;while(n<ts[0].length&&ts.every(x=>x[n]===ts[0][n]))n++;while(n&&/[\w.]/.test(ts[0][n-1])&&/\d/.test(ts[0][n-1]))n--;
 return ts.length>1&&n>3&&!/[a-z]/i.test(ts[0].slice(n))?[ts[0],...ts.slice(1).map(x=>x.slice(n))]:ts}
// Channels in a line: whatever needs a look by name, and those that worked by name while there is room for them.
function dlChips(p){if(!p.channels.length)return '<span class="dch bad">No channel</span>';
 const chip=(c,n)=>{const[w,i,cls]=DLS[c.state]||DLS.sending;return `<span class="dch ${cls}" title="${esc(LB.tr(w)+(c.error?': '+c.error:''))}"><i aria-hidden="true">${i}</i><span translate="no">${esc(n||dlName(c))}</span><span class="vh">${w}</span></span>`};
 const good=p.channels.filter(c=>c.state==='ok'||c.state==='waiting'),rest=p.channels.filter(c=>!good.includes(c)),many=p.channels.length>3&&good.length>1;
 return rest.slice(0,3).map(c=>chip(c)).join('')+(rest.length>3?`<span class="dch bad" translate="no">+${rest.length-3}</span>`:'')+(many?`<span title="${esc(good.map(dlName).join(', '))}">${chip(good[0],String(good.length))}</span>`:good.map(c=>chip(c)).join(''))}
function dlAbout(p,ws){const own=dlHost(p),ts=p.targets.filter(x=>x!==own); // a target that only repeats the device says less than the log line
 return p.alerts>1&&ts.length?hlText((ws.length?ts:dlShort(ts)).join(', '),ws)+(p.target_count>p.targets.length?` <span class="hint">+${p.target_count-p.targets.length}</span>`:''):hlText(cleanLine(p.line),ws)}
function dlRow(p,i,ws){const open=dlKey(p)===DL.open,sv=p.recovered?'ok':p.severity||'info';
 return `<div class="drow${open?' open':''}${p.id?'':' wait'}" role="button" tabindex="0" aria-expanded="${open}" data-click="dlOpen" data-arg="${i}"><span class="t"${p.id?` title="${t(p.time)}">${tt(p.time)}`:` data-due="${i}">`}</span><span class="h" translate="no">${dlHost(p)?hlText(dlHost(p),ws):'Logbell'}</span><span class="r"><span class="dsv ${esc(sv)}"></span>${ws.length?hlText(LB.tr(p.rule),ws):esc(p.rule)}</span><span class="n">${p.alerts}</span><span class="x" translate="no">${dlAbout(p,ws)}</span><span class="c">${dlChips(p)}</span></div>`}
function dlRender(){const rows=DL.rows=[...DL.waiting,...DL.items],ws=dlWords(),box=$('dlList');
 let at=rows.findIndex(p=>dlKey(p)===DL.open),sent=false;
 if(at<0&&DL.open&&DL.open[0]!=='#'&&(at=rows.findIndex(p=>p.id&&p.group===DL.open))>=0){DL.open=dlKey(rows[at]);sent=true} // it was open while it waited: stay with it
 if(at<0)DL.open='';
 const html=rows.length?rows.map((p,i)=>dlRow(p,i,ws)).join(''):`<div class="empty">${ICON.idle}${$('dlClear').hidden?'<b>No notification has been sent yet</b><span>From now on, every one is listed here with all its alerts.</span>':'<b>Nothing matches these filters</b>'}</div>`;
 const pan=$('dlPan');
 if(html!==DL.html){const f=document.activeElement&&box.contains(document.activeElement)&&document.activeElement.classList.contains('drow')?document.activeElement.dataset.key:'';
  if(pan)pan.remove();box.innerHTML=DL.html=html;
  box.querySelectorAll('.drow').forEach((e,i)=>{e.dataset.key=dlKey(rows[i])});
  if(at>=0&&pan)box.children[at].after(pan);
  if(f){const e=[...box.querySelectorAll('.drow')].find(e=>e.dataset.key===f);if(e)e.focus({preventScroll:true})}}
 else if(at<0&&pan)pan.remove();
 dlCount();$('dlMore').hidden=DL.end;
 if(at>=0&&$('dlPan')){const p=rows[at];dlChans(p);if(sent)dlTexts(p);if(sent||p.alerts!==DL.seen)dlAlerts()}}
function dlOpen(i){const p=DL.rows[i];if(!p)return;const was=dlKey(p)===DL.open;DL.open=was?'':dlKey(p);
 const old=$('dlPan');if(old)old.remove();DL.al=[];DL.alQ='';DL.texts=null;DL.html='';
 dlRender();if(was)return;
 const h=dlHost(p),many=p.alerts>10;
 $('dlList').children[i].insertAdjacentHTML('afterend',`<div class="ldet" id="dlPan">${p.merged?`<p>${LB.tr('Related incident:')} <span translate="no">${esc(p.merged)}</span></p>`:''}<section id="dlChans"></section>
 <section><div class="toolbar"><h3>Alerts in this message</h3><span class="hint" id="dlAlN"></span>${many?'<input id="dl_aq" type="search" placeholder="Search in these alerts" aria-label="Search in these alerts" data-input="dlAlTyped">':''}</div><div id="dlAl"></div><button id="dlAlMore" data-click="dlAlMore" hidden>Load more</button></section>
 <details id="dlTexts" hidden><summary>The message as it was sent</summary><div></div></details>
 <div class="acts">${h?'<button data-click="dlSame" data-arg="dl_host">Only this device</button>':''}<button data-click="dlSame" data-arg="dl_rule">Only this rule</button></div></div>`);
 dlChans(p);dlTexts(p);dlAlerts()}
function dlSame(id){const p=DL.rows.find(p=>dlKey(p)===DL.open);if(p)dlOnly(id,id==='dl_host'?dlHost(p):p.rule)}
// How each channel took the message. One that did not get it can be sent it again on its own.
function dlChans(p){const lost=p.channels.filter(c=>c.state==='failed'||c.state==='stopped'),box=$('dlChans');
 const res=c=>{const[w,i,cls]=DLS[c.state]||DLS.sending;return `<span class="dst ${cls}"><i aria-hidden="true">${i}</i>${w}</span>`+(p.messages>1&&c.state!=='waiting'&&c.state!=='ok'?' <span class="hint">'+LBF('{1} of {2} messages',c.parts,p.messages)+'</span>':'')};
 const why=c=>c.state==='stopped'?'<span class="hint">Logbell stopped before this channel confirmed the message</span>':c.error?`<span class="hint" translate="no">${esc(c.error)}</span>`:'';
 const h=!p.channels.length?'<p class="bad">No channel was switched on, so nobody received this.</p>':`<div class="toolbar"><h3>Channels</h3>${lost.length>1?'<button data-click="dlAgain" data-arg="-1">Send again to all that lack it</button>':''}</div>`+p.channels.map(c=>
  `<div class="dcr"><b translate="no">${esc(dlName(c))}</b><span class="hint">${c.name?esc(TN[c.type]||c.type):''}</span><span>${res(c)}</span><span class="hint">${c.state==='waiting'?'':esc(tt(c.time))+(c.tries>Math.max(1,p.messages)?' · '+LBF('{1} attempts',c.tries):'')}</span><span class="w">${why(c)}</span>${lost.includes(c)?`<button data-click="dlAgain" data-arg="${c.n}">Send again</button>`:'<span></span>'}</div>`).join('');
 if(box&&box.dataset.h!==h){box.dataset.h=h;box.innerHTML=h}}
async function dlAgain(n){const p=DL.rows.find(p=>dlKey(p)===DL.open);if(!p||!p.id)return;
 for(const c of p.channels.filter(c=>n<0?c.state==='failed'||c.state==='stopped':c.n===n))
  try{await send('POST','/api/v1/notify/resend',{id:p.id,channel:c.n})}catch(e){toast(dlName(c)+': '+LB.tr(e.message),'bad')}
 dlLoad()}
async function dlTexts(p){if(!p.id)return;const k=dlKey(p);
 try{const d=await get('/api/v1/notify/log/'+p.id),box=$('dlTexts');if(DL.open!==k||!box)return;
  box.hidden=false;box.lastElementChild.innerHTML=d.texts.map(x=>'<pre>'+esc(x)+'</pre>').join('')}catch(e){}}
let dlAlTimer=0,dlAlSeq=0;
function dlAlTyped(){clearTimeout(dlAlTimer);dlAlTimer=setTimeout(()=>{DL.alQ=$('dl_aq').value.trim();dlAlerts()},300)}
function dlAlMore(){dlAlerts(true)}
async function dlAlerts(more){const p=DL.rows.find(p=>dlKey(p)===DL.open);if(!p)return;const k=DL.open,seq=++dlAlSeq,u=new URLSearchParams({limit:DLAL,q:DL.alQ});DL.seen=p.alerts;
 if(p.id)u.set('push',p.id);else u.set('waiting',p.group);
 if(more)u.set('before',DL.al[DL.al.length-1].id);
 try{const rows=await get('/api/v1/notify/log/alerts?'+u),box=$('dlAl');if(DL.open!==k||seq!==dlAlSeq||!box)return;
  DL.al=more?DL.al.concat(rows):rows;$('dlAlMore').hidden=rows.length<DLAL;$('dlAlN').textContent=String(p.alerts);
  const ws=[...dlWords(),...DL.alQ.split(/\s+/)].filter(Boolean);
  box.innerHTML=DL.al.length?DL.al.map(a=>{const ls=(a.samples||[]).length>1?a.samples:[a.message||a.text,...(a.details||[])];
   return `<div class="dar"><span class="t" title="${t(a.time)}">${tt(a.time)}</span><span>${a.recovered?'<span class="lv lv-ok">Recovered</span>':lv(a.level)}</span><span class="h" translate="no">${hlText(a.key,ws)}</span><span class="x" translate="no">${ls.map(l=>'<span>'+hlText(cleanLine(l),ws)+'</span>').join('')}</span></div>`}).join(''):'<p class="hint">No matching records</p>'
 }catch(e){const box=$('dlAl');if(box&&DL.open===k&&!e.offline)box.innerHTML='<p class="bad">'+esc(e.message)+'</p>'}}
$('dlList').addEventListener('keydown',e=>{const r=e.target.closest('.drow');if(r&&e.target===r&&(e.key==='Enter'||e.key===' ')){e.preventDefault();dlOpen(+r.dataset.arg)}});

// ---------- System ----------
const HN={storage:'Storage',audit_write:'Audit log writes',syslog_listener:'Syslog listener',processing_queue:'Processing backlog',audit_integrity:'Audit log integrity',notify_channels:'Notifications',inputs:'Inputs',syslog_tls:'Syslog TLS listener',disk:'Program disk space',archive_disk:'Archive disk space',archive:'Log archive writes'};
// the page that shows more about a failing check
const HPAGE={audit_write:'audit',audit_integrity:'audit',notify_channels:'notify',syslog_listener:'receive',inputs:'receive',syslog_tls:'receive'};
function selfTrouble(bad){const page=HPAGE[bad[0]?.name]||'archive',nav=document.querySelector(`#sub a[href="#${page}"]`),why=bad.map(c=>(/latest error: (.+)/.exec(c.detail)||[])[1]).find(Boolean);
 return bad.map(c=>esc(LB.tr(HN[c.name]||c.name))).join(' · ')+(why?': <span translate="no">'+esc(why)+'</span>':'')+(nav&&nav.style.display!=='none'?' · <a href="#'+page+'">View details</a>':'')}
function fmtBytes(n){
 if(!Number.isFinite(n)||n<0)return '—';
 const units=['B','KiB','MiB','GiB','TiB','PiB'];
 let i=0;
 while(n>=1024&&i<units.length-1){n/=1024;i++}
 return n.toFixed(i?1:0)+' '+units[i]
}
function diskSummary(a){
 if(!a.disk_known)return '<span class="bad">Disk space unavailable</span>';
 const pct=a.free_pct>0&&a.free_pct<0.1?'&lt;0.1':a.free_pct.toFixed(1);
 return '<span class="'+(a.disk_low?'bad':'ok')+'">'+LBF('{1}% free ({2} / {3})',pct,fmtBytes(a.free_bytes),fmtBytes(a.total_bytes))+'</span>'
}
function volumeRow(label,v){
 return v?`<tr><th>${label}</th><td><code>${esc(v.dir||'—')}</code> · ${diskSummary(v)}</td></tr>`:''
}
function srcThresholdOptions(x){const cur=x.threshold_min>0?x.threshold_min:0;const opts=[[0,'Off (default)'],[10,'10 minutes'],[30,'30 minutes'],[60,'1 hour'],[360,'6 hours']];if(cur&&!opts.some(o=>o[0]===cur))opts.push([cur,cur+' min']);return opts.map(([v,n])=>`<option value="${v}" ${cur===v?'selected':''}>${n}</option>`).join('')}
async function loadSys(){
 get('/api/v1/version').then(v=>{const h=$('ovVersion');if(h)h.textContent=v.version||''}).catch(()=>{});
 renderInputs(await get('/api/v1/inputs'))
 try{const a=await get('/api/v1/archive');$('archDir').textContent=a.dir;
  $('archTbl').innerHTML=`<tr><th>Covers</th><td>${a.days?LBF('{1} days (oldest {2})',a.days,esc(a.oldest)):'None yet'}, ${LBF('{1} devices',a.hosts)}</td></tr>`+
  `<tr><th>Size</th><td>${fmtBytes(a.bytes)}</td></tr>`+
  volumeRow('Executable directory',a.program)+volumeRow('Startup working directory',a.working)+
  volumeRow('Data directory space',a.data)+volumeRow('Archive disk space',a)+
  `<tr><th>Searchable here</th><td>${a.db_retention_days?LBF('Last {1} days',a.db_retention_days):LB.tr('All (never pruned)')}; ${LB.tr('older logs are in the archive files')}</td></tr>`+
  (a.errors?`<tr><th>Write failures</th><td class="bad">${LBF('{1} times: {2}',a.errors,esc(a.last_error||''))}</td></tr>`:'')}catch(e){$('archDir').textContent='—';$('archTbl').innerHTML='<tr><td class="bad">Archive information unavailable</td></tr>'}
 const srcs=await get('/api/v1/sources');
 $('srcTbl').innerHTML=srcs&&srcs.length?'<tr><th>Source</th><th>Device name</th><th>Last 24h</th><th>Last seen</th><th>Status</th><th>Silence threshold</th></tr>'+srcs.map(x=>`<tr><td class="main">${esc(x.source)}</td><td>${esc(x.host||'-')}</td><td>${x.count_24h} </td><td>${t(x.last_seen)}</td><td>${x.silent?'<span class="bad">Silent</span>':'<span class="ok">Normal</span>'}</td><td><select data-change="srcThreshold" data-arg="${esc(x.source)}">${srcThresholdOptions(x)}</select></td></tr>`).join(''):'<tr><td class="hint">No logs received yet</td></tr>';
 const u=await get('/api/v1/unrecognized');
 $('unkTbl').innerHTML=u.length?'<tr><th>Source</th><th>Device name</th><th>Inputs</th><th>Count</th><th>Last seen</th><th>Recent samples</th></tr>'+u.map(x=>`<tr><td class="main">${esc(x.source)}</td><td>${esc(x.host||'-')}</td><td>${esc(x.input)}</td><td>${x.count}</td><td>${t(x.last)}</td><td class="raw">${x.sample.map(esc).join('<br>')}</td></tr>`).join(''):'<tr><td class="hint">No unrecognized logs</td></tr>'}
// The address switches should use is computed by the server (when the console was opened via localhost, substitute this machine LAN IP); when it cannot be computed, prompt for this machine IP, never localhost.
function sendHostOf(x){return (x&&x.send_host)||'this server\'s IP'}
var LXTARGET=null,LXTIMER=null;
function linuxCmd(){const x=LXTARGET;if(!x)return '';return `echo '*.* action(type="omfwd" target="${x.h}" port="${x.p}" protocol="tcp" action.resumeRetryCount="-1" queue.type="LinkedList" queue.size="10000")' | sudo tee /etc/rsyslog.d/90-logbell.conf >/dev/null && sudo systemctl restart rsyslog && logger -t logbell-test "hello from $(hostname)"`}
function renderLinuxCmd(){$('lxCmd').textContent=linuxCmd()||'-'}
function copyLinuxCmd(){const v=linuxCmd();if(v&&navigator.clipboard)navigator.clipboard.writeText(v).then(()=>toast('Copied'),()=>toast('Copy failed','bad'))}
// Poll the source list: a source that "only received logs after the click" appearing means this server is connected.
async function watchLinux(){
 clearInterval(LXTIMER);const t0=Date.now(),msg=$('lxMsg');msg.className='hint';msg.textContent='Waiting… (up to 2 minutes)';
 let base=null;
 const tick=async()=>{
  try{const l=await get('/api/v1/logs?'+new URLSearchParams({q:'logbell-test'}))||[],top=l.reduce((n,x)=>Math.max(n,x.id),0);
   if(base===null)base=top;else{const n=l.find(x=>x.id>base);
    if(n){clearInterval(LXTIMER);msg.className='ok';msg.textContent='Test log received, connected:';msg.append(' '+(n.host||n.source));loadSys();return}}}catch(e){}
  if(Date.now()-t0>120000){clearInterval(LXTIMER);msg.className='bad';msg.textContent='No test log arrived within 2 minutes. Check that the server can reach the address and port above (firewall) and run systemctl status rsyslog.'}
 };
 LXTIMER=setInterval(tick,3000);tick();
}
function renderInputs(list){
 const x0=list.find(x=>x.name==='syslog')||list[0]||{},h=sendHostOf(x0);$('slRun').textContent=(x0.addr||'-').replace(/^:/,h+':').replace(/^0\.0\.0\.0:/,h+':');
 document.querySelectorAll('.sendHost').forEach(e=>e.textContent=h);
 LXTARGET=(x0.addr&&!x0.detail)?{h:h,p:(x0.addr.split(':').pop()||'514')}:null;renderLinuxCmd();
 $('slState').innerHTML=!x0.addr?'':x0.detail?'<span class="bad">'+esc(x0.detail)+'</span>':'<span class="ok">● Receiving</span>';
 if(ME.role==='admin'&&document.activeElement!==$('slAddr'))get('/api/v1/syslog-addr').then(r=>{$('slAddr').value=r.saved||''}).catch(()=>{});
 const tx=list.find(x=>x.name==='syslog-tls')||{};
 $('tlsRun').textContent=tx.addr?tx.addr.replace(/^:/,sendHostOf(tx)+':').replace(/^0\.0\.0\.0:/,sendHostOf(tx)+':'):'-';
 $('tlsState').innerHTML=!tx.addr?'<span class="hint">'+esc(tx.detail||'')+'</span>':tx.detail?'<span class="bad">'+esc(tx.detail)+'</span>':'<span class="ok">● Receiving</span>'+(tx.mtls?' (mTLS)':'');
 $('tlsFp').textContent=tx.fingerprint||'-';
 if(ME.role==='admin'&&document.activeElement!==$('tlsCA'))get('/api/v1/syslog-tls').then(r=>{$('tlsOn').checked=!r.disabled;$('tlsAddr').value=r.addr||'';$('tlsReq').checked=!!r.require_client;$('tlsCA').value=r.client_ca||''}).catch(()=>{});
 get('/api/v1/file-watch').then(r=>{renderFW(r)}).catch(()=>{});
 if(ME.role==='admin')get('/api/v1/web-tls').then(renderWebTLS).catch(()=>{});}
function renderFW(r){if(!r)return;
 const ov=r.oversized?'; '+LBF('{1} overlong lines skipped',r.oversized):'';
 $('fwStat').innerHTML=(!r.enabled?'<span class="hint">Disabled</span>':(r.files||0)===0?'<span class="hint">● Enabled, no matching files yet</span>':'<span class="ok">● '+LBF('Watching {1} files ({2} lines read)',esc(String(r.files)),esc(String(r.lines||0)))+ov+'</span>')+(r.last_error?'<br><span class="bad">'+esc(r.last_error)+'</span>':'');
 if(ME.role==='admin'&&document.activeElement!==$('fwPaths')&&document.activeElement!==$('fwOn')){$('fwOn').checked=!!r.enabled;$('fwPaths').value=(r.patterns||[]).join('\n');}}
async function saveFileWatch(){const paths=$('fwPaths').value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);if($('fwOn').checked&&!paths.length){$('fwMsg').textContent='Enter at least one directory or file path to enable file watching';return}try{
 const r=await api('PUT','/api/v1/file-watch',{enabled:$('fwOn').checked,paths});renderFW(r);$('fwMsg').textContent='Saved and applied immediately'}catch(e){$('fwMsg').textContent=e.message}}
const WTMODE={self:'Self-signed certificate',upload:'Uploaded certificate',acme:"Let's Encrypt automatic certificate",off:'Disabled (HTTP only)'};
function webTLSMode(){const m=$('wtMode').value;$('wtUpload').style.display=m==='upload'?'':'none';$('wtAcme').style.display=m==='acme'?'':'none';
 if(m==='upload'||m==='acme')$('wtRedirect').checked=true;if(m==='self')$('wtRedirect').checked=false;$('wtRedirect').disabled=m==='off'}
function renderWebTLS(r){if(!r)return;
 $('wtState').innerHTML=r.mode==='off'?'<span class="bad">● HTTPS disabled, passwords sent in plain text</span>':'<span class="ok">● HTTPS enabled</span> '+esc(WTMODE[r.mode]||r.mode);
 const c=r.cert;const dl=$('wtCertDl');if(dl)dl.style.display=c?'':'none';$('wtCert').textContent=c?(LBF('Certificate: {1}, expires {2}, SHA-256 {3}',(c.dns_names||[]).join(', '),t(c.not_after),c.fingerprint)):(r.mode==='acme'?'Certificate not issued yet (requested automatically on first visit via the domain)':'');
 if(document.activeElement&&document.activeElement.id&&document.activeElement.id.startsWith('wt'))return;
 $('wtMode').value=r.mode;$('wtDomain').value=r.domain||'';$('wtEmail').value=r.email||'';$('wtRedirect').checked=!!r.redirect;webTLSMode();$('wtRedirect').checked=!!r.redirect;
 const lock=!!r.locked;$('wtLock').style.display=lock?'':'none';
 if(lock)$('wtLock').textContent=LBF('Locked by startup flags ({1}); remove the flags and restart to change it here.',r.lock_reason||'');
 ['wtMode','wtDomain','wtEmail','wtRedirect','wtCertPem','wtKeyPem','wtSave'].forEach(id=>{$(id).disabled=lock});
 if(r.warnings&&r.warnings.length)$('wtMsg').textContent=r.warnings.join('; ')}
async function saveWebTLS(){const m=$('wtMode').value;
 if(m==='off'&&!await confirmD('With HTTPS off, passwords and sessions travel in plain text and anyone on the network can eavesdrop. Disable HTTPS anyway?'))return;
 try{const r=await api('PUT','/api/v1/web-tls',{mode:m,domain:$('wtDomain').value,email:$('wtEmail').value,redirect:$('wtRedirect').checked,cert_pem:$('wtCertPem').value,key_pem:$('wtKeyPem').value});
  $('wtCertPem').value='';$('wtKeyPem').value='';renderWebTLS(r);
  $('wtMsg').textContent=LBF('Saved and applied. Reopen the console at the {1} address',(m==='off'?'http':'https')+'://');
  if((m==='off')!==(location.protocol==='http:'))setTimeout(()=>{location.href=(m==='off'?'http:':'https:')+'//'+location.host+location.pathname+location.hash},1200);
 }catch(e){$('wtMsg').textContent=e.message}}
async function saveSyslogTLS(){try{await api('PUT','/api/v1/syslog-tls',{disabled:!$('tlsOn').checked,addr:$('tlsAddr').value,require_client:$('tlsReq').checked,client_ca:$('tlsCA').value});$('tlsMsg').textContent='Saved; restart Logbell to apply'}catch(e){$('tlsMsg').textContent=e.message}}
async function saveSyslogAddr(){try{const r=await api('PUT','/api/v1/syslog-addr',{addr:$('slAddr').value});$('slAddr').value=r.saved;$('slMsg').textContent=r.saved?'Saved; restart Logbell to apply':'Restored the default (:514); applies after restart'}catch(e){$('slMsg').textContent=e.message}}
async function srcThreshold(source,v){try{await api('PUT','/api/v1/sources',{source,threshold_min:+v});loadSys()}catch(e){toast(e.message,'bad');loadSys()}}
async function resetUnknown(){await api('DELETE','/api/v1/unrecognized');loadSys()}
$('rsFile').addEventListener('change',function(){
 $('rsName').textContent=this.files[0]?.name||'No backup file selected';
 $('rsMsg').textContent=''
});
async function restore(){const f=$('rsFile').files[0];if(!f){$('rsMsg').textContent='Choose a backup file first';return}
 if(!await confirmD('Restoring replaces all current settings. Continue?'))return;
 try{const r=await api('POST','/api/v1/restore',JSON.parse(await f.text()));$('rsMsg').textContent=r.users?'Settings and accounts restored. Please sign in again.':'Settings restored';if(r.users)setTimeout(()=>location.href='/login.html',1500)}
 catch(e){
  const message=String(e.message||'');
  const partial=message.startsWith('the configuration was restored but the accounts were not');
  const fallback=partial?'Settings restored, but account recovery failed. Check the account data in the backup.':e instanceof SyntaxError?'The backup file is not valid JSON.':'Restore failed. Check the backup file and encryption key.';
  // The browser's own JSON error and the partial-restore notice have a translated sentence; other server errors are shown as sent.
  $('rsMsg').textContent=partial||e instanceof SyntaxError?fallback:message||fallback
 }}

// ---------- Accounts and audit ----------
function closeStream(){if(ES){ES.close();ES=null}}
async function logout(){closeStream();await api('POST','/api/v1/logout',{}).catch(()=>{});location.href='/login.html'}
async function changePwInline(){if($('pw2_new').value!==$('pw2_new2').value){$('pw2_err').textContent='The new passwords do not match';return}
 try{await api('POST','/api/v1/password',{old_password:$('pw2_old').value,new_password:$('pw2_new').value});closeStream();toast('Password changed. Please sign in again');setTimeout(()=>location.href='/login.html',800)}catch(e){$('pw2_err').textContent=e.message}}
async function changePw(){if($('pw_new').value!==$('pw_new2').value){$('pw_err').textContent='The new passwords do not match';return}
 try{await api('POST','/api/v1/password',{old_password:$('pw_old').value,new_password:$('pw_new').value});toast('Password changed. Please sign in again.');setTimeout(logout,900)}catch(e){$('pw_err').textContent=e.message}}
function genPw(){const cs='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789-_!@#%',a=crypto.getRandomValues(new Uint8Array(16));return [...a].map(x=>cs[x%cs.length]).join('')+'a1A-'}
let USERS=[],editingU=-1;
async function loadUsers(){USERS=(await get('/api/v1/users')).users;
 $('userTbl').innerHTML='<tr><th>Username</th><th>Role</th><th>Status</th><th>Last sign-in</th><th>Password changed</th><th></th></tr>'+USERS.map((u,i)=>`<tr class="${u.disabled?'row-off':''}"><td class="main" translate="no">${esc(u.name)}</td><td>${{admin:'Admin',operator:'Operator',viewer:'Viewer'}[u.role]}</td>
 <td>${u.disabled?'Disabled':u.must_change?'Must change password':'Normal'}</td><td>${u.last_login&&!u.last_login.startsWith('0001')?t(u.last_login):'-'}</td><td class="mg">${t(u.pass_changed)}</td>
 <td><button data-click="editUser" data-arg="${i}">Edit</button> <button class="btn-d mg" data-click="delUser" data-arg="${i}">Delete</button></td></tr>`).join('')}
function editUser(i){editingU=i;const u=i<0?{role:'viewer'}:USERS[i];$('uTitle').textContent=i<0?'New account':LBF('Edit account {1}',u.name);
 $('u_name').value=u.name||'';$('u_name').disabled=i>=0;$('u_role').value=u.role;$('u_dis').checked=!!u.disabled;$('u_pw').value=i<0?genPw():'';
 $('u_pwl').textContent=i<0?'Initial password':'Reset password';$('u_pw').placeholder=i<0?'':'Leave empty to keep';$('u_err').textContent='';dlgUser.showModal()}
async function saveUser(){const b={name:$('u_name').value.trim(),role:$('u_role').value,disabled:$('u_dis').checked,password:$('u_pw').value};
 try{await api(editingU<0?'POST':'PUT','/api/v1/users',b);dlgUser.close();loadUsers()}catch(e){$('u_err').textContent=e.message}}
async function delUser(i){if(!await confirmD(LBF('Delete account {1}?',USERS[i].name)))return;try{await api('DELETE','/api/v1/users?name='+encodeURIComponent(USERS[i].name));loadUsers()}catch(e){toast(e.message,'bad')}}
// Audit details: render the request content as "field: value", long lists as counts only, and the raw text under "raw content", instead of pasting whole JSON into the table.
const AK={name:'Name',role:'Role',user:'Username',username:'Username',password:'Password',new_password:'New password',old_password:'Current password',expires_days:'Days valid',scope:'Permission scope',
 rule:'Rule',key:'Object',comment:'Note',reason:'Reason',host:'Devices',hours:'Duration (hours)',minutes:'Duration (minutes)',url:'Address',addr:'Address',enabled:'Enabled',disabled:'Disabled',
 source:'Source',threshold_min:'Silence threshold (minutes)',type:'Type',secret:'Secret',community:'Community',version:'Version',id:'ID'};
const AV={viewer:'Viewer',operator:'Operator',admin:'Admin',read:'Viewer',true:'Yes',false:'No'};
function auditDetail(d){if(!d)return'';let v;try{v=JSON.parse(d)}catch(e){return /^[\[{]/.test(d)?rawText(d):`<span class="raw">${esc(d.slice(0,300))}</span>`} // a long request is stored cut off
 const val=(x,k)=>Array.isArray(x)?LBF('{1} items',x.length):x&&typeof x==='object'?LBF('{1} fields',Object.keys(x).length):x===''?LB.tr('(empty)'):typeof x==='boolean'||k==='role'||k==='scope'?LB.tr(AV[x]||String(x)):String(x); // an account may be named like a role
 const parts=Array.isArray(v)?[LBF('{1} items',v.length)]:v&&typeof v==='object'?Object.entries(v).map(([k,x])=>`${esc(LB.tr(AK[k]||k))}: ${esc(val(x,k))}`):[esc(val(v))];
 return parts.join('; ')+' '+rawText(d)}
const rawText=d=>`<details class="hint"><summary>Raw content</summary><span class="raw">${esc(d)}</span></details>`;
// Operations from old versions that had no Chinese name and recorded the API path directly.
const OLDACT={'PUT /api/v1/sources':'change log source settings','POST /api/v1/rules/backtest':'backtest rule on log history'};
async function loadAudit(){const a=await get('/api/v1/audit');
 $('auditTbl').innerHTML='<tr><th>#</th><th style="width:150px">Time</th><th>User</th><th>IP</th><th>Action</th><th>Result</th><th>Details</th></tr>'+a.map(e=>`<tr><td>${e.seq}</td><td class="nw">${t(e.time)}</td><td translate="no">${esc(e.user)}</td><td>${esc(e.ip)}</td><td class="main">${esc(OLDACT[e.action]||e.action)}${e.target?' <span class="tag">'+esc(e.target)+'</span>':''}</td>
 <td>${e.result==='ok'?'<span class="ok">Succeeded</span>':'<span class="bad">Failed</span>'}</td><td class="wide" style="max-width:520px">${auditDetail(e.detail)}</td></tr>`).join('')}
async function verifyAudit(){const r=await get('/api/v1/audit/verify');$('auditMsg').innerHTML=r.ok?'<span class="ok">✓ '+esc(r.message)+'</span> <span class="hint">'+LB.tr('Last hash')+' '+esc((r.last_hash||'').slice(0,16))+'…</span>':'<span class="bad">✗ '+esc(r.message)+'</span>'}

get('/api/v1/version').then(v=>{const h=$('ovVersion');if(h)h.textContent=v.version||''}).catch(()=>{});
(async()=>{ME=await get('/api/v1/me');CSRF=ME.csrf;$('who').innerHTML='';$('who').append(ME.user+' (',Object.assign(document.createElement('span'),{textContent:LB.tr(ME.role_name)}),')');
 if(ME.role!=='admin')document.querySelectorAll('.adm').forEach(e=>e.style.display='none');
 if(ME.must_change){$('pwTitle').textContent='First sign-in: please change your password';$('pwCancel').style.display='none';document.body.classList.add('forcepw');dlgPw.show();return}
 route();loadLogs();refresh();setInterval(refresh,5000)})();

// ---- Event delegation: pages use no inline event handlers, so the CSP can forbid inline scripts ----
// data-click / data-change / data-input = global function name; data-arg = argument (pure numbers passed as numbers); data-checked = append the checked state
const ACT={
 retryMatch:a=>retryMatch(a),
 monSort:k=>monSort(k),
 monToggleSel:(k,el)=>monToggleSel(k,el),
 monToggleAllSel:(a,el)=>monToggleAllSel(a,el),
 renderMonitored:()=>renderMonitored(),
 pmSetFilt:(di,el)=>pmSetFilt(di,el),
 pmSetShowUndesc:(di,el)=>pmSetShowUndesc(di,el),
 pmAdvToggle:()=>pmAdvToggle(),
 pmDevAdv:di=>pmDevAdv(di),
 pmV3Marks:()=>pmV3Marks(),
 pmDevProtoChange:di=>pmDevProtoChange(di),
 pmToggleAll:(di,el)=>pmToggleAll(di,el),
 removeParent:(a,el)=>el.parentNode.remove(),
 evDel:a=>{EVSEL.delete(a);renderEv()},
 evToggle:(a,el)=>{el.checked?EVSEL.add(a):EVSEL.delete(a);renderEv()},
 fillPw:()=>{$('u_pw').value=genPw()},
 filterHost:a=>{$('host').value=a;loadLogs();$('logCard').scrollIntoView({block:'start'})},
 logRow:(a,el,ev)=>{if(!ev.target.closest('a'))toggleLog(a)},
 toggleHistLog:(a,el,ev)=>{if(!ev.target.closest('a,button'))toggleHistLog(a)},
 alertOpen:i=>{const x=ALERTS[i];if(!x)return;const k=alertGroupKey(x);AOPEN.has(k)?AOPEN.delete(k):AOPEN.add(k);renderAlerts()},
 toggleAlertSel:(i,el)=>{for(const x of groupOf(i).filter(canAckAlert)){const k=alertSelKey(x);el.checked?ASEL.add(k):ASEL.delete(k)}
  const card=el.closest('.acard');if(card)card.classList.toggle('checked',el.checked);updateBatchBar()},
 toggleAllAlerts:(a,el)=>{ASHOW.forEach(([x])=>{if(canAckAlert(x)){const k=alertSelKey(x);el.checked?ASEL.add(k):ASEL.delete(k)}});renderAlerts()},
 copyLinuxCmd,watchLinux,
 openDlg:a=>$(a).showModal(),
 closeDlg:a=>$(a).close(),
 wizTog:(a,el)=>wizEvent(a,el.checked),
 wizWord:(i,el)=>{el.checked?W.log.on.add(i):W.log.on.delete(i);wizDraw()},
 wizDevTok:(a,el)=>{const h=W.log.m.host||W.log.m.source;W.hosts=el.checked?[h]:W.hosts.filter(x=>x!==h);$('dlgWiz').querySelector(`[name=wz_dev][value=${W.hosts.length?'some':'all'}]`).checked=true;wizDraw()},
 wizTypeTok:(a,el)=>{const{module,mnemonic}=W.log.m;if(el.checked)Object.assign(W.base,{module,mnemonic});else{delete W.base.module;delete W.base.mnemonic}wizDraw()},
};
function dispatch(type,ev){
 const el=ev.target.closest&&ev.target.closest('[data-'+type+']');if(!el)return;
 const name=el.dataset[type],fn=ACT[name]||window[name];if(typeof fn!=='function')return;
 const args=[];if('arg' in el.dataset){const a=el.dataset.arg;args.push(/^-?\d+$/.test(a)?+a:a)}
 try{const r=ACT[name]?fn(args[0],el,ev):fn(...args.concat('checked' in el.dataset?[el.checked]:[]));
  if(r&&r.catch)r.catch(e=>toast(e.message,'bad'))}catch(e){toast(e.message,'bad')}
 if(type==='click'&&(el.tagName==='A'||el.tagName==='BUTTON'))ev.preventDefault();
}
['click','change','input'].forEach(t=>document.addEventListener(t,e=>dispatch(t,e)));
document.addEventListener('submit',e=>{if('nosubmit' in e.target.dataset)e.preventDefault()});


// ---------- Port traffic monitor (SNMP) ----------
// PM is the list of devices; PM_EDIT is the one open in the editor. A ticked port is monitored. An edit takes effect
// when it is saved: one port with the button in its row, or everything at once; the page stays where it is.
let PM=[], PM_SORT={k:'',dir:1}, pmBusy=false, pmReady=false, PM_EDIT=null; // null = device list; a device = one-time editor for it
const pmBase=new WeakMap(), pmFilters=new WeakMap(), pmQueries=new WeakMap(), pmShowUndesc=new WeakMap(), pmMissing=new WeakMap();
// Port settings of devices deleted in this session, keyed by address, so
// delete-then-re-add of the same switch restores the saved ports instead
// of losing them. Session only: a page reload drops it, and the delete
// confirmation says so. The community is never kept here.
const pmDeleted=new Map();
const pmAddrKey=(a,port)=>String(a||'').trim().toLowerCase().replace(/:(\d+)$/,(m,p)=>port?'':m)+':'+(Number(port)||161);
const pmAddrShow=d=>esc(d.addr)+((d.port&&d.port!==161)?':'+d.port:'');
function pmRememberDeleted(d){
 const saved=pmBase.get(d)?.device;
 const ports=(saved?.ports||d.ports||[]).map(p=>({...p}));
 if(!ports.length)return;
 pmDeleted.set(pmAddrKey(d.addr,d.port),{name:d.name,port:d.port||161,enabled:d.enabled,interval_sec:d.interval_sec,confirm:d.confirm,quick_confirm:d.quick_confirm,alert_unreachable:d.alert_unreachable,ports});
}
const pmBare=x=>{const{has_community,has_v3_auth,has_v3_priv,last_poll,next_poll,last_error,live,...cfg}=x;return cfg};
const savePorts=change=>editList('/api/v1/portmon',ds=>change(ds.map(pmBare)));
const pmSet=['tag','interval_sec','min_mbps','up_pct','down_pct','abs_up_mbps','abs_down_mbps'],pmSeen=['name','alias','speed_mbps','oper_status'];
const pmOwn=['port','community','snmp_version','v3_user','v3_auth_proto','v3_auth_pass','v3_priv_proto','v3_priv_pass','enabled','interval_sec','confirm','quick_confirm','alert_unreachable'];
// A port nobody has saved yet, as discovery lists it.
const pmNew={enabled:false,min_mbps:50,up_pct:50,down_pct:50,abs_up_mbps:0,abs_down_mbps:0};
const pmSaved=(d,p)=>pmBase.get(d)?.ports.get(p.index);
const pmPick=(a,b,keys)=>Object.fromEntries(keys.filter(k=>(a[k]||'')!==(b[k]||'')).map(k=>[k,a[k]])); // what a has that differs from b
const pmDiffers=(a,b,keys)=>keys.some(k=>(a[k]||'')!==(b[k]||''));
function pmRemember(d,saved){
 pmBase.set(d,{device:saved,ports:new Map((saved.ports||[]).map(p=>[p.index,p]))});
}
// Takes over the list from the server. The device open in the editor keeps the edits that were not saved with it;
// done says what was: 'all', 'device', the index of a port, or null for nothing.
function pmTake(list,done=null){
 const d=PM_EDIT,key=x=>pmAddrKey(x.addr,x.port),s=d&&list.find(x=>d.id?x.id===d.id:key(x)===key(d));
 PM=list.map(x=>{if(x===s){pmRebase(d,x,done);return d}
  const c=structuredClone(x);c.ports||=[];pmRemember(c,x);return c});
 if(d&&!s){if(d.id)PM_EDIT=null;else PM.push(d)}
}
function pmRebase(d,s,done){
 const base=pmBase.get(d),now=new Map((s.ports||[]).map(p=>[p.index,p])),was=p=>base?.ports.get(p.index);
 const ports=d.ports.flatMap(p=>{
  const cur=now.get(p.index),edits=done==='all'||done===p.index?{}:pmPick(p,was(p)||pmNew,['enabled',...pmSet]);
  now.delete(p.index);
  if(cur)return[{...cur,...edits}];
  return was(p)&&!Object.keys(edits).length?[]:[p]}); // deleted, unless it was being changed here
 const own=!base||done==='all'||done==='device'?{}:pmPick(d,base.device,pmOwn);
 Object.assign(d,structuredClone(s),{last_poll:s.last_poll,last_error:s.last_error,live:s.live},own,{ports:ports.concat(structuredClone([...now.values()]))});
 pmRemember(d,s);
}
// What saving a port will do: start or stop monitoring it, or change its settings. Empty when there is nothing to save.
function pmTodo(d,p){
 const old=pmSaved(d,p)||pmNew;
 if(!!p.enabled!==!!old.enabled)return p.enabled?'start':'stop';
 return pmDiffers(old,p,pmSet)?'edit':'';
}
const pmDevTodo=d=>pmBase.has(d)&&pmDiffers(pmBase.get(d).device,d,pmOwn);
const pmDirty=d=>!pmBase.has(d)||pmDevTodo(d)||d.ports.some(p=>pmTodo(d,p));
// The device as it is to be saved: what was changed here on top of what the server has now, so a port paused on
// another page in the meantime stays paused.
function pmMerge(d,cur,what){
 const base=pmBase.get(d),out={...cur},all=what==='all',mine=new Map(d.ports.filter(p=>all||what===p.index).map(p=>[p.index,p]));
 if(all||what==='device')Object.assign(out,pmPick(d,base.device,pmOwn));
 // Ticking ports of a device that is off is meant to monitor them.
 if(!out.enabled&&!base.device.enabled&&[...mine.values()].some(p=>pmTodo(d,p)==='start'))out.enabled=true;
 out.ports=(cur.ports||[]).map(p=>{const m=mine.get(p.index);mine.delete(p.index);
  return m?{...p,...pmPick(m,base.ports.get(p.index)||pmNew,['enabled',...pmSet,...pmSeen])}:p});
 out.ports.push(...[...mine.values()].filter(p=>pmTodo(d,p)&&(p.enabled||!base.ports.has(p.index)))); // one deleted elsewhere is back only if it was ticked here
 return out;
}
function pmLock(busy){
 pmBusy=busy;
 $('p-ports').inert=busy;
 $('p-ports').setAttribute('aria-busy',String(busy));
 // Visible double-submit guard: a slow discovery must not look like
 // nothing happened, or the operator clicks add again and duplicates it.
 for(const b of document.querySelectorAll('[data-click=addPortDev]')){b.disabled=busy;
  b.textContent=busy?'Discovering ports…':'Add device & discover ports'}
}
function pmMessage(text,error=false){
 $('pm_msg').textContent=text;
 $('pm_msg').className=error?'bad':'hint';
}
async function loadPortMon(){
 if(pmBusy)return;
 const place=pmPlace();
 pmLock(true);
 try{
  pmTake(await get('/api/v1/portmon'));
  pmReady=true;
  pmMessage('');
  pmRedraw(place);
 }catch(e){
  pmReady=false;
  pmMessage(e.message,true);
  const retry=document.createElement('button');
  retry.dataset.click='loadPortMon';
  retry.textContent='Reload';
  $('pm_msg').append(retry);
 }
 finally{pmLock(false)}
}
function pmSortBy(k){
 if(PM_SORT.k===k)PM_SORT.dir=-PM_SORT.dir;
 else PM_SORT={k,dir:1};
 renderPortMon();
}
function pmHasDesc(p){const a=String(p.alias||'').trim();return !!a&&a!=='-'&&a.toLowerCase()!==String(p.name||'').trim().toLowerCase()}
function pmHasDescMix(d){
 const ports=d.ports||[];
 const withDesc=ports.some(pmHasDesc);
 const withoutDesc=ports.some(p=>!pmHasDesc(p));
 return withDesc&&withoutDesc;
}
function pmSetFilt(di,el){
 pmFilters.set(PM[di],el.value);
 renderPortMon();
}
function pmSetShowUndesc(di,el){
 pmShowUndesc.set(PM[di],el.checked);
 renderPortMon();
}
function pmVisible(d,p){
 // What is monitored or about to change is never hidden.
 if(!pmShowUndesc.get(d)&&!p.enabled&&!pmTodo(d,p)&&pmHasDescMix(d)&&!pmHasDesc(p))return false;
 const q=(pmQueries.get(d)||'').trim().toLowerCase();
 if(q&&!((p.name||'')+' '+(p.alias||'')).toLowerCase().includes(q))return false;
 switch(pmFilters.get(d)){
 case 'sel':return p.enabled;
 case 'unsel':return !p.enabled;
 case 'pending':return !!pmTodo(d,p);
 default:return true;
 }
}
function pmSummary(di){
 const d=PM[di];
 const shown=$('pmBox'+di).querySelectorAll('[data-pm$=":enabled"]');
 const checked=Array.from(shown).filter(el=>el.checked).length;
 const all=$('pmAll'+di);
 all.checked=checked>0&&checked===shown.length;
 all.indeterminate=checked>0&&checked<shown.length;
 all.disabled=!shown.length;
 const on=d.ports.filter(p=>p.enabled).length,todo=d.ports.map(p=>pmTodo(d,p)),n=x=>todo.filter(y=>y===x).length,dev=pmDevTodo(d);
 const parts=[LBF('{1} of {2} ports ticked',on,d.ports.length)];
 for(const[count,text]of[[n('start'),'{1} to start'],[n('stop'),'{1} to stop'],[n('edit'),'{1} modified']])
  if(count)parts.push('<b>'+LBF(text,count)+'</b>');
 if(dev)parts.push('<b>'+LB.tr('Device settings changed')+'</b>');
 if(!pmDirty(d))parts.push(LB.tr('Everything is saved'));
 $('pmSum').innerHTML=parts.join(' · ')+(on&&!d.enabled?' · <span class="txt-warn">'+LB.tr('The device is off, so its ports are not polled')+'</span>':'');
 $('pmSaveAll').disabled=$('pmDiscard').disabled=!pmDirty(d);
 $('pmDevActs').hidden=!dev;
}
function pmRowActs(d,p){
 if(pmTodo(d,p))return `<button class="btn-p" data-click="pmSavePort" data-arg="${p.index}">Save</button> <button data-click="pmUndoPort" data-arg="${p.index}">Undo</button>`;
 return pmSaved(d,p)?`<button class="btn-d" data-click="pmDelPort" data-arg="${p.index}">Delete</button>`:'';
}
function pmEdit(el){
 if($('pm_msg').textContent)pmMessage('');
 const [di,key,field]=(el.dataset.pm||el.dataset.pmd).split(':');
 const d=PM[di], obj=field?d.ports[key]:d;
 obj[field||key]=el.type==='checkbox'?el.checked:el.type==='number'?Number(el.value):el.value;
 if(!field&&key==='v3_user')d.snmp_version=String(el.value).trim()?'v3':'v2c';
 if(field){
  const tr=el.closest('tbody'),td=tr.querySelector('.pm-acts'),acts=pmRowActs(d,obj);
  tr.classList.toggle('pm-chg',!!pmTodo(d,obj));
  if(td.shown!==acts)td.innerHTML=td.shown=acts;
  PM_DRAWN.rows.set(obj.index,'');
 }else PM_DRAWN.page='';
 return di;
}
let pmComposing=false;
function pmApplyQuery(el){
 const di=Number(el.dataset.pmq), pos=el.selectionStart, val=el.value;
 pmQueries.set(PM[di],val);
 renderPortMon();
 const inp=$('pmQ'+di);
 if(inp){inp.focus();try{inp.setSelectionRange(pos,pos)}catch{}}
}
$('pmDevs').addEventListener('compositionstart',e=>{if(e.target.matches('[data-pmq]'))pmComposing=true});
$('pmDevs').addEventListener('compositionend',e=>{if(e.target.matches('[data-pmq]')){pmComposing=false;pmApplyQuery(e.target)}});
$('pmDevs').addEventListener('keydown',e=>{ // Enter saves what the field belongs to: the port, or the device
 if(e.key!=='Enter'||e.isComposing||!e.target.matches('input[data-pm],input[data-pmd]'))return;
 e.preventDefault();
 const d=PM_EDIT,p=e.target.dataset.pm&&d.ports[e.target.dataset.pm.split(':')[1]];
 if(p?pmTodo(d,p):pmDevTodo(d))pmPut(p?p.index:'device');
});
$('pmDevs').addEventListener('input',e=>{
 if(e.target.matches('[data-pmq]')){if(pmComposing||e.isComposing)return;pmApplyQuery(e.target);return}
 if(e.target.matches('[data-pm],[data-pmd]'))pmSummary(pmEdit(e.target));
});
function pmBulk(di,mode){
 const box=$('pmBox'+di);
 for(const el of box.querySelectorAll('[data-pm$=":enabled"]')){
  el.checked=mode==='invert'?!el.checked:mode;
  pmEdit(el);
 }
 pmSummary(di);
}
function pmToggleAll(di,el){pmBulk(di,el.checked)}
function pmInvert(di){pmBulk(di,'invert')}
function pmNum(v){return v==null?'':v}
function pmSortVal(pr,lv,k){switch(k){
 case 'enabled':return pr.enabled?1:0;case 'name':return (pr.name||'').toLowerCase();
 case 'alias':return (pr.alias||'').toLowerCase();
 case 'status':return lv.oper_status||pr.oper_status||0;case 'in':return lv.in_mbps||0;
 case 'out':return lv.out_mbps||0;case 'tag':return (pr.tag||'').toLowerCase();
 default:return pr[k]||0}}
function pmAdvToggle(){const row=$('pm_v3'),open=row.style.display==='none';row.style.display=open?'flex':'none';$('pm_adv_btn').setAttribute('aria-expanded',String(open));if(open)pmV3Marks()}
function pmDevAdv(di){const row=$('pmDevV3'+di);if(row)row.style.display=row.style.display==='none'?'flex':'none'}
// Required marks follow the chosen protocols: username always, auth
// password when auth is on, priv password when priv is on. Priv needs
// auth, so picking priv with auth off turns SHA256 on instead of
// letting the save fail later.
function pmV3Marks(){
 if($('pm_priv').value!=='none'&&$('pm_auth').value==='none')$('pm_auth').value='sha256';
 const auth=$('pm_auth').value!=='none',priv=$('pm_priv').value!=='none';
 $('pm_auth_req').style.display=auth?'':'none';
 $('pm_authpass').placeholder=LB.tr(auth?'required':'optional');
 $('pm_priv_req').style.display=priv?'':'none';
 $('pm_privpass').placeholder=LB.tr(priv?'required':'optional');
}
function pmDevProtoChange(di){const d=PM[Number(di)];if(!d)return;
 if((d.v3_priv_proto||'none')!=='none'&&(d.v3_auth_proto||'sha256')==='none')d.v3_auth_proto='sha256';
 renderPortMon()}
// A filled v3 username means v3; otherwise the community above is used.
function pmCredFromForm(){const user=$('pm_user').value.trim();return {snmp_version:user?'v3':'v2c',community:$('pm_comm').value,
 v3_user:user,v3_auth_proto:$('pm_auth').value,v3_auth_pass:$('pm_authpass').value,
 v3_priv_proto:$('pm_priv').value,v3_priv_pass:$('pm_privpass').value}}
function pmCredOf(d){return {snmp_version:d.snmp_version||'v2c',community:d.community||'',
 v3_user:d.v3_user||'',v3_auth_proto:d.v3_auth_proto||'sha256',v3_auth_pass:d.v3_auth_pass||'',
 v3_priv_proto:d.v3_priv_proto||'none',v3_priv_pass:d.v3_priv_pass||''}}
function pmAuthOpts(cur){return [['none','No auth'],['md5','MD5'],['sha1','SHA1'],['sha224','SHA224'],['sha256','SHA256'],['sha384','SHA384'],['sha512','SHA512']]
 .map(([v,l])=>`<option value="${v}"${cur===v?' selected':''}>${l}</option>`).join('')}
function pmPrivOpts(cur){return [['none','No priv'],['des','DES'],['aes128','AES128'],['aes192','AES192'],['aes256','AES256']]
 .map(([v,l])=>`<option value="${v}"${cur===v?' selected':''}>${l}</option>`).join('')}
function pmListHtml(){
 if(!PM.length)return '<p class="hint">No devices yet. Enter a device IP above; its ports are discovered automatically. Tick the ports to monitor and save.</p>';
 const rows=PM.map((d,di)=>{
  const saved=pmBase.get(d)?.device;
  const mon=(saved?.ports||d.ports||[]).filter(x=>x.enabled).length;
  return `<tr><td><b>${esc(d.name)}</b>${d.name!==pmAddrShow(d)?'<br><span class="hint">'+pmAddrShow(d)+'</span>':''}</td><td><label class="switch"><input type="checkbox" data-change="pmToggleDev" data-arg="${di}" role="switch" aria-label="${esc(d.name)}" data-checked${d.enabled?' checked':''}><span class="sw-track"></span> <span>${d.enabled?'Enabled':'Disabled'}</span></label></td>`+
  `<td>${(saved?.ports||d.ports||[]).length}</td><td>${mon}</td>`+
  `<td>${(d.last_poll&&t(d.last_poll)!=='-'?esc(t(d.last_poll)):'Never polled')+(d.last_error?'<br>'+noData(d.last_error):'')}</td>`+
  `<td class="pm-acts"><button data-click="pmEditDev" data-arg="${di}">Edit ports</button> <button data-click="discoverPortDev" data-arg="${di}">Rediscover</button> <button class="btn-d" data-click="delPortDev" data-arg="${di}">Delete device</button></td></tr>`}).join('');
 return '<div class="pm-scroll"><table><tr><th>Devices</th><th>Status</th><th>Saved ports</th><th>Monitored</th><th>Last poll</th><th>Action</th></tr>'+rows+'</table></div>';
}
function pmEditDev(di){PM_EDIT=PM[di];renderPortMon()}
async function pmToggleDev(di,on){
 const d=PM[Number(di)];if(!d)return;
 try{pmTake(await savePorts(ds=>ds.map(x=>x.id===d.id?{...x,enabled:!!on}:x)));renderPortMon()}
 catch(e){toast(e.message,'bad');loadPortMon()}}
// Where the reader is in the editor, to be found again after it was drawn anew.
function pmPlace(){
 const a=document.activeElement,box=$('pmDevs').querySelector('.pm-scroll');
 return{row:a?.closest?.('[id^=pmRow]')?.id,field:a?.dataset?.pm?.split(':')[2]||'enabled',dev:a?.dataset?.pmd,top:box?.scrollTop||0,left:box?.scrollLeft||0};
}
function pmRedraw(at){
 renderPortMon();
 const box=$('pmDevs').querySelector('.pm-scroll');if(!PM_EDIT||!box)return;
 box.scrollTop=at.top;box.scrollLeft=at.left;
}
function pmFocus(at){
 const el=at.row?$(at.row)?.querySelector(`[data-pm$=":${at.field}"]`):at.dev&&$('pmDevs').querySelector(`[data-pmd="${at.dev}"]`);
 if(el)el.focus({preventScroll:true});
}
function pmUndoPort(i){
 const d=PM_EDIT,p=d.ports.find(x=>x.index===+i),old=pmSaved(d,p)||pmNew,at=pmPlace();
 for(const k of['enabled',...pmSet])p[k]=old[k];
 pmRedraw(at);pmFocus(at);
}
function pmUndoDev(){
 const d=PM_EDIT,at=pmPlace(),old=pmBase.get(d).device;
 for(const k of pmOwn)d[k]=old[k];
 pmRedraw(at);
}
// Gives up what was not saved. A device that was never saved is not added.
function pmDiscard(){
 const d=PM_EDIT,at=pmPlace();if(!d)return;
 if(!pmBase.has(d)){PM_EDIT=null;PM=PM.filter(x=>x!==d);renderPortMon();pmMessage('Adding cancelled; nothing saved');return}
 pmRebase(d,pmBase.get(d).device,'all');
 for(const p of d.ports)if(!pmSaved(d,p))Object.assign(p,pmNew,{tag:''});
 pmRedraw(at);pmMessage('Cancelled; unsaved changes were discarded');
}
async function pmBack(){
 const d=PM_EDIT;if(!d)return;
 if(pmDirty(d)){
  const r=await dlg({title:LBF('Changes on {1} are not saved.',d.name),alt:'Discard changes',ok:'Save and back'});
  if(!r)return;
  if(r==='alt'){pmDiscard();if(!PM_EDIT)return}else if(!await pmPut('all'))return;
 }
 PM_EDIT=null;renderPortMon();pmMessage('');
}
addEventListener('beforeunload',e=>{if(PM_EDIT&&pmDirty(PM_EDIT))e.preventDefault()});
// The figures move while the editor is open; nothing that is being edited is touched.
async function pmLive(){
 const d=PM_EDIT;if(!d?.id||pmBusy||document.hidden||location.hash!=='#ports')return;
 const s=(await get('/api/v1/portmon')).find(x=>x.id===d.id);
 if(!s||d!==PM_EDIT||pmBusy)return;
 Object.assign(d,{live:s.live,last_error:s.last_error,last_poll:s.last_poll});
 const live=pmLiveOf(d),di=PM.indexOf(d);
 d.ports.forEach((p,pi)=>{const tr=$('pmRow'+p.index);if(!tr)return;
  pmFigures(d,p,live[p.index]).forEach((h,i)=>{const td=tr.rows[0].cells[3+i];if(td.shown!==h)td.innerHTML=td.shown=h});
  PM_DRAWN.rows.set(p.index,pmRowHtml(d,di,pi,live))});
 $('pmErr').textContent=pmErrText(d);
}
setInterval(()=>pmLive().catch(()=>{}),5000); // the bar says it when the server is gone
const pmLiveOf=d=>Object.fromEntries((d.live||[]).map(x=>[x.index,x]));
const pmErrText=d=>d.last_error?LBF('No SNMP data: {1}',LB.tr(d.last_error)):'';
// Status, in and out of a port, by what is saved: a port that was only ticked is not polled yet.
function pmFigures(d,p,lv={}){
 const on=!!pmSaved(d,p)?.enabled,dev=!!pmBase.get(d)?.device.enabled,st=lv.updated_at?lv.oper_status:p.oper_status;
 return[pmMissing.get(d)?.has(p.index)?'<span class="hint">'+LB.tr('Not found on the device')+'</span>':portState(p.paused?'paused':st===1?'up':st&&st!==4?'down':'',on&&dev&&d.last_error),
  rateCell(lv,'in',on,dev,d.last_error,p.paused),rateCell(lv,'out',on,dev,d.last_error,p.paused)];
}
// The editor as it was drawn. A switch can have hundreds of ports: when only some rows changed, only those are drawn again.
// What was typed into is drawn again in any case: page and rows forget it in pmEdit.
let PM_DRAWN=null;
function pmDraw(page,rows){
 const was=PM_DRAWN;PM_DRAWN={page,rows};
 if(was?.page!==page||[...was.rows.keys()].join()!==[...rows.keys()].join()){$('pmDevs').innerHTML=page.replace('<!--rows-->',()=>[...rows.values()].join(''));return}
 for(const[index,html]of rows)if(html!==was.rows.get(index))$('pmRow'+index).outerHTML=html;
}
function pmRowHtml(d,di,pi,live){
 const pr=d.ports[pi];
 const num=(f,label,unit)=>`<input type="number" min="0" data-pm="${di}:${pi}:${f}" value="${pmNum(pr[f])}" aria-label="${esc(LB.tr(label))}"> ${unit}`;
 const note=esc(LB.tr('Note: your own label for this port. It is shown with the port in alerts and lists; it does not change monitoring.')),floor=esc(LB.tr('Floor Mbps: spike and drop alerts only fire when the current rate or the baseline rate reaches this floor. Below the floor, changes do not alert. 0 means no floor.'));
 return `<tbody id="pmRow${pr.index}"${pmTodo(d,pr)?' class="pm-chg"':''}><tr><td><input type="checkbox" aria-label="${esc(pr.name||'#'+pr.index)}" data-pm="${di}:${pi}:enabled" ${pr.enabled?'checked':''}></td>
  <td><b>${esc(pr.name||('#'+pr.index))}</b></td>
  <td>${esc(pr.alias||'-')}</td>
  ${pmFigures(d,pr,live[pr.index]).map(h=>'<td>'+h+'</td>').join('')}
  <td><span class="pm-tip" data-tip="${note}"><input data-pm="${di}:${pi}:tag" value="${esc(pr.tag||'')}" placeholder="Note" aria-label="${note}"></span></td>
  <td class="pm-acts">${pmRowActs(d,pr)}</td></tr>
  <tr class="pm-lim"><td></td><td colspan="7"><div><span class="pm-tip" data-tip="${floor}"><b>${LB.tr('Floor')}</b> ${num('min_mbps','Floor Mbps','Mbps')}</span><span><b>${LB.tr('Surge')}</b> ${num('up_pct','Spike %','%')} ${num('abs_up_mbps','Spike Mbps','Mbps')}</span><span><b>${LB.tr('Fall')}</b> ${num('down_pct','Drop %','%')} ${num('abs_down_mbps','Drop Mbps','Mbps')}</span></div></td></tr></tbody>`}
function renderPortMon(){
 const pth=(k,lbl)=>`<th class="sortable${PM_SORT.k===k?' on':''}" data-click="pmSortBy" data-arg="${k}" title="Click to sort">${LB.tr(lbl)}${PM_SORT.k===k?(PM_SORT.dir>0?' ▲':' ▼'):''}</th>`;
 if(PM_EDIT&&!PM.includes(PM_EDIT))PM_EDIT=null;
 const addBar=$('pmAddBar');if(addBar)addBar.style.display=PM_EDIT?'none':'';
 const v3Row=$('pm_v3');if(v3Row&&PM_EDIT)v3Row.style.display='none';
 $('pmActs').hidden=!PM_EDIT;
 if(!PM_EDIT){$('pmDevs').innerHTML=pmListHtml();PM_DRAWN=null;return}
 const d=PM_EDIT,di=PM.indexOf(d);
 const PM_FILT=pmFilters.get(d)||'all';
 let idx=(d.ports||[]).map((pr,pi)=>pi).filter(pi=>pmVisible(d,d.ports[pi]));
 const live=pmLiveOf(d);
 if(PM_SORT.k)idx.sort((a,b)=>{const va=pmSortVal(d.ports[a],live[d.ports[a].index]||{},PM_SORT.k),vb=pmSortVal(d.ports[b],live[d.ports[b].index]||{},PM_SORT.k);
  return (typeof va==='string'?String(va).localeCompare(String(vb)):va-vb)*PM_SORT.dir});
 const rows=new Map(idx.map(pi=>[d.ports[pi].index,pmRowHtml(d,di,pi,live)]));
 const stopped=[...pmBase.get(d)?.ports.values()||[]].filter(p=>!p.enabled).length;
 const page=`<div class="pm-box" id="pmBox${di}"><div class="pm-dev"><div class="toolbar"><b class="pm-name">${esc(d.name)}</b>${d.name!==pmAddrShow(d)?'<span class="hint">'+pmAddrShow(d)+'</span>':''}
   <label class="switch"><input type="checkbox" role="switch" data-pmd="${di}:enabled" ${d.enabled?'checked':''}><span class="sw-track"></span> ${LB.tr('Enabled')}</label>
   <span class="grow"></span><button data-click="discoverPortDev" data-arg="${di}">${LB.tr('Rediscover ports')}</button><span id="pmDevActs" hidden><button class="btn-p" data-click="pmSaveDev">Save</button> <button data-click="pmUndoDev">Undo</button></span></div>
   <div class="toolbar pm-set"><b>${LB.tr('Polling')}</b>
   <label>${LB.tr('Interval (s)')} <input size="4" style="width:64px" type="number" min="10" max="3600" data-pmd="${di}:interval_sec" value="${d.interval_sec||60}"></label>
   <label>${LB.tr('Confirm count')} <input size="3" style="width:56px" type="number" min="1" max="20" data-pmd="${di}:confirm" value="${d.confirm||2}"></label>
   <label title="${esc(LB.tr('When something looks wrong, a port is read every 10 seconds until that is certain, instead of at its interval.'))}"><input type="checkbox" data-pmd="${di}:quick_confirm" ${d.quick_confirm!==false?'checked':''}> ${LB.tr('Recheck trouble every 10 s')}</label>
   <label title="${esc(LB.tr('“Port traffic” shows a device that does not answer in any case.'))}"><input type="checkbox" data-pmd="${di}:alert_unreachable" ${d.alert_unreachable?'checked':''}> ${LB.tr('Alert when the device does not answer')}</label></div>
   <div class="toolbar pm-set"><b>${LB.tr('Connection')}</b>
   <label>${LB.tr('Community')} <input type="password" size="12" style="width:120px" data-pmd="${di}:community" value="${esc(d.community||'')}" placeholder="public" title="Community (optional, blank = public)" autocomplete="off"></label>
   <label>${LB.tr('Port')} <input type="number" min="1" max="65535" size="5" style="width:80px" data-pmd="${di}:port" value="${d.port||161}"></label>
   <button data-click="pmDevAdv" data-arg="${di}">${LB.tr('Advanced')}</button> <span class="hint" id="pmErr">${esc(pmErrText(d))}</span></div>
   ${`<div class="toolbar" id="pmDevV3${di}" style="display:${d.v3_user?'flex':'none'}">

   <label>Username <span class="req" title="required">*</span> <input size="11" style="width:104px" data-pmd="${di}:v3_user" value="${esc(d.v3_user||'')}" placeholder="required" autocomplete="off"></label>
   <label>Auth <select data-pmd="${di}:v3_auth_proto" data-change="pmDevProtoChange" data-arg="${di}">${pmAuthOpts(d.v3_auth_proto||'sha256')}</select></label>
   <label>Auth password ${(d.v3_auth_proto||'sha256')!=='none'?'<span class="req" title="required">*</span>':''} <input type="password" size="11" style="width:104px" data-pmd="${di}:v3_auth_pass" value="${esc(d.v3_auth_pass||'')}" placeholder="${(d.v3_auth_proto||'sha256')!=='none'?'required':'optional'}" autocomplete="off"></label>
   <label>Priv (optional) <select data-pmd="${di}:v3_priv_proto" data-change="pmDevProtoChange" data-arg="${di}">${pmPrivOpts(d.v3_priv_proto||'none')}</select></label>
   <label>Privacy password ${(d.v3_priv_proto||'none')!=='none'?'<span class="req" title="required">*</span>':''} <input type="password" size="11" style="width:104px" data-pmd="${di}:v3_priv_pass" value="${esc(d.v3_priv_pass||'')}" placeholder="${(d.v3_priv_proto||'none')!=='none'?'required':'optional'}" autocomplete="off"></label>
   </div>`}</div>
   <div class="toolbar pm-bulk">
    <input type="search" id="pmQ${di}" data-pmq="${di}" value="${esc(pmQueries.get(d)||'')}" placeholder="${esc(LB.tr('Search port or description'))}" aria-label="${esc(LB.tr('Search port or description'))}" style="width:200px">
    <select data-change="pmSetFilt" data-arg="${di}" title="Filter by ticked state">
    <option value="all"${PM_FILT==='all'?' selected':''}>All</option>
    <option value="sel"${PM_FILT==='sel'?' selected':''}>Selected only</option>
    <option value="unsel"${PM_FILT==='unsel'?' selected':''}>Unselected only</option>
    <option value="pending"${PM_FILT==='pending'?' selected':''}>Changed</option></select>
    <label class="switch"><input type="checkbox" role="switch" data-change="pmSetShowUndesc" data-arg="${di}"${pmShowUndesc.get(d)?' checked':''}><span class="sw-track"></span> ${LB.tr('Show undescribed')}</label>
    <label><input id="pmAll${di}" type="checkbox" data-change="pmToggleAll" data-arg="${di}"> ${LB.tr('Select all visible')}</label>
    <button data-click="pmInvert" data-arg="${di}">${LB.tr('Invert selection')}</button><span class="grow"></span>
    ${stopped?`<button class="btn-d" data-click="pmDelStopped">${esc(LBF('Delete stopped ports ({1})',stopped))}</button>`:''}
   </div>
   <p class="hint">Ticked ports are monitored. Save a single port in its row or with Enter, or all changes below. An unticked port keeps its settings.</p>
   <div class="pm-scroll"><table><tr>${pth('enabled','Monitor')}${pth('name','Port')}${pth('alias','Description')}${pth('status','Status')}${pth('in','In Mbps / baseline')}${pth('out','Out Mbps / baseline')}${pth('tag','Note')}<th>Action</th></tr>${rows.size?'<!--rows-->':'<tr><td colspan="8" class="hint">No ports match the filter, or none yet: click “Rediscover ports”</td></tr>'}</table></div></div>`;
 pmDraw(page,rows);
 pmSummary(di);
}
function pmConfig(d,ports){
 const {id,name,addr,port,enabled,interval_sec,confirm,quick_confirm=true,alert_unreachable=false,default_min_mbps,default_up_pct,default_down_pct,default_abs_up_mbps,default_abs_down_mbps}=d;
 return {id,name,addr,port:port||161,...pmCredOf(d),enabled,interval_sec,confirm,quick_confirm,alert_unreachable,default_min_mbps,default_up_pct,default_down_pct,default_abs_up_mbps,default_abs_down_mbps,ports};
}
// Saves the device open in the editor: 'all', 'device' for its own settings, or one port by its index.
async function pmPut(what){
 const d=PM_EDIT,at=pmPlace();if(!d||pmBusy)return false;
 if(!pmBase.has(d)&&!d.ports.some(p=>p.enabled)){pmMessage('Tick the ports to monitor first',true);return false}
 pmLock(true);
 try{
  pmTake(await savePorts(ds=>{
   if(!pmBase.has(d))return[...ds,pmConfig(d,d.ports.filter(p=>what==='all'?pmTodo(d,p):p.index===what))];
   if(!ds.some(x=>x.id===d.id))throw new Error('The device no longer exists');
   return ds.map(x=>x.id===d.id?pmMerge(d,x,what):x)}),what);
  pmRedraw(at);pmMessage('');
  const p=d.ports.find(x=>x.index===what);
  toast(what==='all'?LBF('Saved. Ports monitored on {1}: {2}',d.name,d.ports.filter(x=>x.enabled).length):LBF('Saved: {1}',p?p.name||'#'+p.index:d.name));
  return true;
 }catch(e){pmMessage(e.message,true);toast(e.message,'bad');return false}
 finally{pmLock(false);pmFocus(at)}
}
function pmSaveAll(){return pmPut('all')}
function pmSaveDev(){return pmPut('device')}
function pmSavePort(i){return pmPut(+i)}
// Deleting asks first and is done at once, here as on the traffic page.
async function pmDrop(question,gone,said){
 const d=PM_EDIT,at=pmPlace();if(!d||pmBusy||!await confirmD(question))return;
 pmLock(true);
 try{pmTake(await savePorts(ds=>ds.map(x=>x.id===d.id?{...x,ports:(x.ports||[]).filter(p=>!gone(p))}:x)));pmRedraw(at);toast(said)}
 catch(e){toast(e.message,'bad')}
 finally{pmLock(false)}
}
function pmDelPort(i){
 const p=PM_EDIT?.ports.find(x=>x.index===+i);if(!p)return;
 return pmDrop(LBF('Delete port “{1}” and its settings? Other ports are unaffected.',p.name||'#'+p.index),x=>x.index===p.index,LB.tr('Deleted'));
}
function pmDelStopped(){
 const n=[...pmBase.get(PM_EDIT)?.ports.values()||[]].filter(p=>!p.enabled).map(p=>p.index);
 return pmDrop(LBF('Delete the settings of all ports that are not monitored ({1})? Monitored ports are unaffected.',n.length),x=>!x.enabled&&n.includes(x.index),LB.tr('Deleted'));
}
async function delPortDev(di){
 const d=PM[di];
 const saved=pmBase.get(d)?.device;
 const n=saved?.ports?.length||0, mon=saved?.ports?.filter(p=>p.enabled).length||0;
 const warn=n?LBF('The {1} saved ports ({2} monitored) are deleted too. Adding the same address again in this session restores the port settings; they cannot be restored after reloading the page.',n,mon):'';
 if(!await confirmD(LBF('Delete port monitoring of device “{1}”?',d.name)+' '+warn))return;
 try{const list=await savePorts(ds=>ds.filter(x=>x.id!==d.id));pmRememberDeleted(d);pmTake(list);renderPortMon();toast('Deleted')}
 catch(e){toast(e.message,'bad');loadPortMon()}
}
async function addPortDev(){return pmDiscover()}
async function discoverPortDev(di){return pmDiscover(PM[di])}
async function pmDiscover(d){
 if(pmBusy||!pmReady)return;
 const addr=d?d.addr:$('pm_addr').value.trim();
 const port=d?(d.port||161):(Number($('pm_port').value)||161);
 if(!addr)return pmMessage('Enter the device IP first',true);
 if(port<1||port>65535)return pmMessage('Invalid SNMP port (1-65535)',true);
 if(!d){
  const dup=PM.find(x=>pmAddrKey(x.addr,x.port)===pmAddrKey(addr,port));
  if(dup){PM_EDIT=dup;renderPortMon();
   pmMessage(LBF('That address is already added ({1}); the existing device was opened instead of adding a duplicate. Click “Rediscover ports” to discover its ports again.',dup.name),true);
   return}
 }
 const cred=d?pmCredOf(d):pmCredFromForm();
 pmLock(true);
 pmMessage('Discovering ports…');
 try{
  const r=await api('POST','/api/v1/portmon/discover',{id:d?.id,addr,port,...cred});
  if(!r.ports?.length)return pmMessage('No ports discovered',true);
  const gone=d?null:pmDeleted.get(pmAddrKey(addr,port));
  const old=new Map((d?.ports||gone?.ports||[]).map(p=>[p.index,p]));
  let restored=0;
  const ports=r.ports.map(x=>{
   const prev=old.get(x.index);
   if(prev&&gone)restored++;
   old.delete(x.index);
   return {...(prev||{...pmNew,enabled:!d&&x.oper_status===1}),
    index:x.index,name:x.name,alias:x.alias,speed_mbps:x.speed_mbps,oper_status:x.oper_status};
  });
  if(d){
   pmMissing.set(d,new Set(old.keys())); // kept: a line card may only be out for a while
   d.ports=ports.concat([...old.values()]);
   pmFilters.delete(d);pmQueries.delete(d);pmShowUndesc.delete(d);
   PM_EDIT=d;
  }else{
   if(gone)pmDeleted.delete(pmAddrKey(addr,port));
   const nd={id:'',name:gone?.name||addr,addr,port,...cred,
    enabled:gone?gone.enabled:true,interval_sec:gone?.interval_sec||60,confirm:gone?.confirm||2,quick_confirm:gone?.quick_confirm??true,alert_unreachable:!!gone?.alert_unreachable,ports};
   PM.push(nd);PM_EDIT=nd;
   // Keep the typed community in the form, like name and address: clearing
   // only it made delete-then-re-add silently send public and time out.
  }
  renderPortMon();
  pmMessage(LBF('Found {1} ports.',ports.length)+(restored?' '+LBF('Restored {1} port settings saved before deletion.',restored):'')+' '+LBF('Tick the ports to monitor, then save.'));
 }catch(e){pmMessage(e.message,true)}
 finally{pmLock(false)}
}


// The state of a port as a coloured label. Without data there is a dash; why is said once, at the device.
const portState=(st,title)=>st==='up'||st==='down'?'<span class="pst pst-'+st+'">'+st+'</span>':st==='paused'?'<span class="pst">'+LB.tr('Paused')+'</span>':'<span class="hint"'+(title?' title="'+esc(LB.tr(title))+'"':'')+'>—</span>';
// rateCell renders one direction's live rate and its baseline, or why there is no number yet.
function rateCell(lv,dir,portEnabled,devEnabled,lastError,paused){
 const inw=dir==='in',none=why=>'<span class="hint" title="'+esc(LB.tr(why))+'">—</span>';
 if(paused)return none('Paused'); // not polled: never show a stale rate as current
 if(inw?lv.has_in:lv.has_out){const st=inw?lv.in_state:lv.out_state;
  return '<b class="rate'+(st?' rate-off':'')+'">'+(inw?lv.in_mbps:lv.out_mbps)+(st==='spike'?' ▲':st==='drop'?' ▼':'')+'</b> <span class="hint base">/ '+((inw?lv.base_in_mbps:lv.base_out_mbps)??'-')+'</span>'}
 if(!portEnabled)return none('Not monitored');
 if(!devEnabled)return none('Device disabled');
 if(lastError)return none(lastError);
 return '<span class="hint">'+LB.tr((inw?lv.no_in:lv.no_out)?'Device returned no counter':lv.updated_at?'Sampled; rate after next poll':'Waiting for first poll')+'</span>'}

let MON=[],MON_SORT={k:'device',dir:1},MON_TIMER=null,MON_LOADING=false,MON_SEQ=0;const MON_SEL=new Set();
// What is known about a port: up, down, paused, or nothing, as while its device does not answer.
const monState=x=>x.paused?'paused':!x.live.updated_at||[0,4].includes(x.live.oper_status)?'':x.live.oper_status===1?'up':'down';
const monFails=x=>x.devEnabled&&!x.paused&&!!x.lastError&&!monState(x);
const monShown=()=>{const q=($('mon_q').value||'').trim().toLowerCase(),dev=$('mon_dev').value,st=$('mon_status').value;
 return MON.filter(x=>(!dev||x.device===dev)&&(!st||(st==='fails'?monFails(x):monState(x)===st))&&(!q||(x.device+' '+x.addr+' '+x.name+' '+(x.alias||'')+' '+(x.tag||'')).toLowerCase().includes(q)))};
const noData=err=>'<span class="txt-warn" title="'+esc(LB.tr(err))+'">'+LB.tr('No SNMP data')+'</span>';
function monOnlyFails(){const s=$('mon_status');s.value=s.value==='fails'?'':'fails';renderMonitored()}
const monKey=x=>(x.devId||x.addr)+'|'+x.index;
async function loadMonitored(){
 if(MON_LOADING)return; // overlapping refreshes let a slow stale reply overwrite a newer one
 MON_LOADING=true;const seq=++MON_SEQ;
 const btn=document.querySelector('[data-click=loadMonitored]');
 if(btn){btn.disabled=true;btn.textContent='Refreshing…'}
 try{const devs=await get('/api/v1/portmon');
  if(seq!==MON_SEQ)return;
  MON=[];
  if(!MON_TIMER)MON_TIMER=setInterval(()=>{if(location.hash==='#monitored'&&!document.hidden)loadMonitored()},5000);
  for(const d of devs){const live=Object.fromEntries((d.live||[]).map(x=>[x.index,x]));
   for(const pr of d.ports||[])if(pr.enabled)MON.push({_i:MON.length,device:d.name||d.addr,devId:d.id,addr:d.addr,devEnabled:!!d.enabled,lastError:d.last_error||'',devEvery:d.interval_sec||60,nextPoll:d.next_poll,...pr,live:live[pr.index]||{}})}
  const keys=new Set(MON.map(monKey));for(const k of[...MON_SEL])if(!keys.has(k))MON_SEL.delete(k);
  renderMonitored();
 }catch(e){if(seq===MON_SEQ)$('monTbl').innerHTML='<tr><td class="hint">'+esc(e.message)+'</td></tr>'}
 finally{MON_LOADING=false;if(btn){btn.disabled=false;btn.textContent='Refresh'}}}
// Ports stand below their device. A column sorts them there, and the devices by their first port; the third click goes back to the names.
function monSort(k){MON_SORT=MON_SORT.k!==k?{k,dir:1}:MON_SORT.dir>0?{k,dir:-1}:{k:'device',dir:1};renderMonitored()}
function monVal(x,k){switch(k){
 case 'device':return (x.device||'').toLowerCase();
 case 'port':return (x.name||'').toLowerCase();
 case 'status':return['paused','up','down',''].indexOf(monState(x));
 case 'in':return x.live.in_mbps||0;
 case 'out':return x.live.out_mbps||0;
 case 'every':return x.interval_sec||x.devEvery;
 case 'tag':return (x.tag||'').toLowerCase();
 default:return ''}}
const everyText=s=>s<=90||s%60?LBF('{1} s',s):s%3600?LBF('{1} min',s/60):LBF('{1} h',s/3600);
const monWait=at=>{const s=Math.round((new Date(at)-Date.now())/1000);return !(s>0)?'':everyText(s<=90?s:Math.round(s/60)*60)};
// How often a port is read, and when that was the last time.
function everyCell(x,adm){
 const own=everyText(x.interval_sec||x.devEvery),at=x.live.updated_at,on=x.devEnabled&&!x.paused,title=x.interval_sec?'Set for this port':'As set for the device';
 const s=at?Math.max(0,Math.round((Date.now()-new Date(at))/1000)):0;
 return (adm?'<button type="button" class="lnk'+(x.interval_sec?'':' mut')+'" data-click="monEvery" data-arg="'+x._i+'" title="'+title+'">'+own+'</button>':'<span'+(x.interval_sec?'':' class="hint"')+' title="'+title+'">'+own+'</span>')+
  (!on||!at?'':x.live.every_sec<(x.interval_sec||x.devEvery)?'<br><span class="every-fast">'+LBF('now every {1}',everyText(x.live.every_sec))+'</span>':'<br><span class="hint">'+(s<90?LBF('{1} s ago',s):ago(at))+'</span>')}
function renderMonitored(){
 const devs=[...new Set(MON.map(x=>x.device))].sort((a,b)=>a.localeCompare(b,'zh-CN'));
 const cur=$('mon_dev').value;
 const devHtml='<option value="">All devices</option>'+devs.map(d=>'<option'+(d===cur?' selected':'')+' value="'+esc(d)+'">'+esc(d)+'</option>').join('');
 if($('mon_dev').innerHTML!==devHtml)$('mon_dev').innerHTML=devHtml;
 const rows=monShown();
 rows.sort((a,b)=>{const va=monVal(a,MON_SORT.k),vb=monVal(b,MON_SORT.k);
  let c=(typeof va==='number'&&typeof vb==='number')?va-vb:String(va).localeCompare(String(vb),'zh-CN',{numeric:true});
  if(c===0)c=String(a.device).localeCompare(String(b.device),'zh-CN')||String(a.name).localeCompare(String(b.name),'zh-CN',{numeric:true});
  return c*MON_SORT.dir});
 $('monCount').textContent=LBF('Monitored {1} ports · {2} devices · Visible {3} · updated {4}',MON.length,devs.length,rows.length,tt(new Date().toISOString()));
 const silent=new Set(MON.filter(monFails).map(x=>x.devId)).size,fail=$('monFail');
 fail.hidden=!silent;fail.textContent=LBF('{1} devices without SNMP data',silent);fail.setAttribute('aria-pressed',String($('mon_status').value==='fails'));
 const th=(k,lbl,title='Click to sort')=>'<th class="sortable'+(MON_SORT.k===k?' on':'')+'" data-click="monSort" data-arg="'+k+'" title="'+title+'">'+LB.tr(lbl)+(MON_SORT.k===k?(MON_SORT.dir>0?' ▲':' ▼'):'')+'</th>';
 const adm=typeof ME!=='undefined'&&ME&&ME.role==='admin';
 const selN=MON.filter(x=>MON_SEL.has(monKey(x))).length;
 for(const id of['monBatchEdit','monBatchPause','monBatchResume','monBatchDel']){const b=$(id);if(b){b.style.display=adm?'':'none';b.disabled=!selN}}
 const sn=$('monSelN');if(sn)sn.textContent=adm&&selN?LBF('{1} selected',selN):'';
 const allSel=adm&&rows.length>0&&rows.every(x=>MON_SEL.has(monKey(x)));
 const byDev=new Map();for(const x of rows)byDev.has(x.devId)?byDev.get(x.devId).push(x):byDev.set(x.devId,[x]);
 const row=x=>{const st=monState(x);
  return '<tr>'+(adm?'<td class="sel"><input type="checkbox" data-change="monToggleSel" data-arg="'+esc(monKey(x))+'" aria-label="Select port (batch actions)"'+(MON_SEL.has(monKey(x))?' checked':'')+'></td>':'')+
  '<td class="nm"><b>'+esc(x.name||('#'+x.index))+'</b>'+(x.alias?'<br><span class="hint">'+esc(x.alias)+'</span>':'')+'</td>'+
  '<td class="stt">'+(!st&&!x.live.updated_at&&!x.lastError&&x.devEnabled?'<span class="hint">'+LB.tr('Unknown (not polled yet)')+'</span>':portState(st,x.lastError))+'</td>'+
  '<td class="in">'+rateCell(x.live,'in',true,x.devEnabled,x.lastError,x.paused)+'</td>'+
  '<td class="out">'+rateCell(x.live,'out',true,x.devEnabled,x.lastError,x.paused)+'</td>'+
  '<td class="more nowrap">'+everyCell(x,adm)+'</td>'+
  '<td class="more">'+esc(x.tag||'-')+'</td>'+
  '<td class="more hint">'+LBF('Floor {1} · surge {2}%/{3}M · drop {4}%/{5}M',x.min_mbps||0,x.up_pct||0,x.abs_up_mbps||0,x.down_pct||0,x.abs_down_mbps||0)+'</td>'+
  (adm?'<td class="more nowrap"><button data-click="monTogglePause" data-arg="'+x._i+'">'+(x.paused?'Resume':'Pause')+'</button> <button data-click="monEdit" data-arg="'+x._i+'">Edit</button> <button class="btn-d" data-click="monDelPort" data-arg="'+x._i+'">Delete</button></td>':'')+'</tr>'};
 // The band of a device says once what holds for all its ports.
 const band=l=>{const x=l[0],bad=l.find(monFails),again=bad&&monWait(x.nextPoll);
  return '<tr class="band"><td colspan="9"><b>'+esc(x.device)+'</b>'+(x.device===x.addr?'':' <span class="hint">'+esc(x.addr)+'</span>')+
   (!x.devEnabled?' <span class="hint">'+LB.tr('Device disabled')+'</span>':bad?' '+noData(x.lastError)+' <span class="hint why">'+esc(LB.tr(x.lastError))+(again?' · '+LBF('next attempt in {1}',again):'')+'</span>':'')+'</td></tr>'};
 $('monTbl').innerHTML='<tr>'+(adm?'<th class="sel"><input type="checkbox" data-change="monToggleAllSel" aria-label="Select all visible" title="Select all visible"'+(allSel?' checked':'')+'></th>':'')+th('port','Port')+th('status','Status')+th('in','In Mbps / baseline')+th('out','Out Mbps / baseline')+th('every','Interval','The interval is how often the device is asked for a port; click it to change it, or select several ports and use “Batch edit”. When something looks wrong, a port is read every 10 seconds until that is certain.')+th('tag','Note')+'<th>Threshold</th>'+(adm?'<th title="Pause stops polling and alerts of a port and keeps its settings. Edit changes its note and thresholds. Delete ends its monitoring.">Action</th>':'')+'</tr>'+
 ([...byDev.values()].map(l=>'<tbody>'+band(l)+l.map(row).join('')+'</tbody>').join('')||
  '<tr><td colspan="9" class="hint" style="padding:18px;text-align:center">'+(MON.length?'No ports match the filter':'No monitored ports yet; tick and save them in “SNMP discovery”')+'</td></tr>')}

// One port, edited where it is listed. Only what was changed is sent, on top of what the server has.
function monEvery(i){monEdit(i,'interval_sec')}
function monEdit(i,field){
 const x=MON[i];if(!x)return;
 const name=x.device+' / '+(x.name||'#'+x.index);
 monForm(name,x.alias||'',x,async v=>{
  const patch=pmPick(v,x,pmSet);
  if(Object.keys(patch).length)await monBatchApply(p=>{Object.assign(p,patch)},new Set([monKey(x)]));
  toast(LBF('Saved: {1}',name))},field);
}
async function monDelPort(i){
 const x=MON[i];if(!x)return;
 if(!await confirmD(LBF('Delete monitored port “{1}”? It will no longer be monitored; other ports are unaffected.',x.device+' / '+(x.name||('#'+x.index)))))return;
 try{
  await monBatchApply(()=>false,new Set([monKey(x)]));
  toast('Monitored port deleted');
  loadMonitored();
 }catch(e){toast(e.message,'bad')}
}

function monToggleSel(k,el){el.checked?MON_SEL.add(k):MON_SEL.delete(k);renderMonitored()}
function monToggleAllSel(a,el){
 for(const x of monShown())el.checked?MON_SEL.add(monKey(x)):MON_SEL.delete(monKey(x));
 renderMonitored()}
// One save for every selected port across devices: fn changes a port, or returns false to delete it.
const monBatchApply=(fn,keys=MON_SEL)=>savePorts(ds=>ds.map(d=>({...d,
 ports:(d.ports||[]).filter(p=>!keys.has((d.id||d.addr)+'|'+p.index)||fn(p)!==false)})));
// Pause keeps the port's saved settings; the server stops polling and
// alerting for it until it is resumed. No confirmation: it is one click
// to undo, and nothing is deleted.
async function monTogglePause(i){
 const x=MON[i];if(!x)return;
 try{await monBatchApply(p=>{p.paused=!x.paused},new Set([monKey(x)]));
  toast(x.paused?LB.tr('Port resumed'):LB.tr('Port paused'));loadMonitored()}
 catch(e){toast(e.message,'bad')}}
async function monBatchSetPaused(paused){
 const n=MON_SEL.size;if(!n)return;
 try{await monBatchApply(p=>{p.paused=paused});
  toast(paused?LBF('Paused {1} ports',n):LBF('Resumed {1} ports',n));loadMonitored()}
 catch(e){toast(e.message,'bad')}}
function monBatchPause(){return monBatchSetPaused(true)}
function monBatchResume(){return monBatchSetPaused(false)}
async function monBatchDel(){
 const n=MON_SEL.size;if(!n)return;
 if(!await confirmD(LBF('Delete the {1} selected monitored ports? They will no longer be monitored; other ports are unaffected.',n)))return;
 try{await monBatchApply(()=>false);MON_SEL.clear();toast(LBF('Deleted {1} monitored ports',n));loadMonitored()}catch(e){toast(e.message,'bad')}}
function monBatchEdit(){
 const n=MON_SEL.size;if(!n)return;
 monForm(LBF('Batch edit {1} ports',n),'Blank fields stay unchanged; only filled fields apply.',null,async v=>{
  if(!Object.keys(v).length)throw new Error('Nothing filled in to change');
  await monBatchApply(p=>{Object.assign(p,v)});toast(LBF('Batch-edited {1} ports',n))});
}
// The settings of a port in a dialog: those of x, or blank fields for several ports at once.
function monForm(title,hint,x,save,field='tag'){
 const box=document.createElement('dialog');box.className='dlg mon-form';
 box.innerHTML=`<form><h3>${esc(title)}</h3>${hint?'<p>'+esc(LB.tr(hint))+'</p>':''}<div class="mon-fields">`+
  [['tag','Note'],['interval_sec','Interval'],['min_mbps','Floor Mbps'],['up_pct','Spike %'],['abs_up_mbps','Spike Mbps'],['down_pct','Drop %'],['abs_down_mbps','Drop Mbps']].map(([k,l])=>
   k==='interval_sec'?`<label>${esc(LB.tr(l))}${monEveryField(x)}</label>`:
   `<label>${esc(LB.tr(l))}<input name="${k}" ${k==='tag'?'maxlength="200"':'type="number" min="0" step="any"'} value="${x?esc(String(x[k]||(k==='tag'?'':0))):''}"></label>`).join('')+
  `</div><p class="bad" role="alert"></p><div class="dlg-btns"><button type="button">${LB.tr('Cancel')}</button><button class="primary">${LB.tr('Save')}</button></div></form>`;
 document.body.append(box);
 const form=box.firstChild,[no,ok]=box.querySelectorAll('button');
 box.onclose=()=>box.remove();no.onclick=()=>box.close();
 form.onsubmit=async e=>{e.preventDefault();
  const v={};for(const f of form.querySelectorAll('[name]'))if(x||f.value.trim()!=='')v[f.name]=f.name!=='tag'?Number(f.value):f.value.trim();
  ok.disabled=true;
  try{await save(v);box.close();loadMonitored()}
  catch(err){ok.disabled=false;box.querySelector('.bad').textContent=LB.tr(err.message)}};
 form.elements.interval_sec.onchange=e=>{ // the menu becomes a field for any other number of seconds
  if(e.target.value!=='custom')return;
  const f=document.createElement('input');
  Object.assign(f,{name:'interval_sec',type:'number',min:10,max:3600,required:true,placeholder:LB.tr('10 to 3600 seconds')});
  e.target.replaceWith(f);f.focus()};
 box.showModal();const f=form.elements[field];f.focus();f.select?.();
}
function monEveryField(x){
 const now=x?.interval_sec||0,steps=[10,30,60,300],o=(v,t,on)=>`<option value="${v}"${on?' selected':''}>${esc(t)}</option>`;
 if(now&&!steps.includes(now))steps.push(now);
 return '<select name="interval_sec">'+(x?'':o('',LB.tr('Unchanged'),1))+o(0,x?LBF('As the device ({1})',everyText(x.devEvery)):LB.tr('As the device'),x&&!now)+
  steps.sort((a,b)=>a-b).map(s=>o(s,everyText(s),s===now)).join('')+o('custom',LB.tr('Other…'))+'</select>';
}

// ---------- History queries ----------
let H={last:0,inited:false,seq:0};
async function histInit(){if(H.inited)return;H.inited=true;
 const d=new Date(Date.now()-864e5),p=n=>String(n).padStart(2,'0');
 $('hFrom').value=`${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
 const c=await get('/api/v1/catalog');$('hEv').insertAdjacentHTML('beforeend',c.events.map(e=>`<option value="${esc(e.id)}" >${esc(LB.tr(e.name))}</option>`).join(''));
 $('hKind').addEventListener('change',()=>{document.querySelectorAll('.hLog').forEach(x=>x.style.display=$('hKind').value==='logs'?'':'none');histSearch()});
 histSearch()}
function histParams(){const p=new URLSearchParams({from:$('hFrom').value,to:$('hTo').value,host:$('hHost').value,q:$('hQ').value,limit:200});
 if($('hKind').value==='logs'){p.set('max_severity',$('hSev').value);p.set('event',$('hEv').value)}return p}
async function histSearch(){H.last=0;H.seq++;HLOGS=new Map();$('hTbl').innerHTML='';await histMore()}
async function histMore(){const p=histParams(),seq=H.seq;if(H.last)p.set('before',H.last);const logs=$('hKind').value==='logs';
 try{const rows=await get((logs?'/api/v1/logs?':'/api/v1/alerts/history?')+p);
  if(seq!==H.seq)return; // another search was started meanwhile
  if(!H.last)$('hTbl').innerHTML=logs?'<tr><th>Received</th><th>Devices</th><th>Level</th><th>Module</th><th>Content</th></tr>':'<tr><th>Time</th><th>Rule</th><th>Object</th><th>Level</th><th>Content</th></tr>';
  $('hTbl').insertAdjacentHTML('beforeend',rows.map(r=>logs?row(r):`<tr><td class="nw">${t(r.time)}</td><td class="main">${esc(r.rule)}</td><td>${r.host&&r.key!==r.host?esc(r.key)+' '+alertHost(r.host,''):alertHost(r.key)}</td><td>${lv(r.level)}</td><td class="raw">${esc(r.text||r.message)}${r.merged?'<br><span class="hint">'+LB.tr('Related incident:')+' '+esc(r.merged)+'</span>':''}${handlingTags(r)}</td></tr>`).join(''));
  if(rows.length)H.last=rows[rows.length-1].id;$('hMore').style.display=rows.length<200?'none':'';
  $('hMsg').textContent=rows.length||H.last?'':'No matching records'}catch(e){$('hMsg').textContent=e.message}}



// ---------- Dialogs: confirm and input (replacing the browser built-in confirm / prompt) ----------
// confirmD(text, isDangerous) -> Promise<boolean>; askD(title, description, input label, small print) -> Promise<string|null>
const T=s=>window.LB?LB.tr(s):s;
function dlg(o){return new Promise(res=>{
 const prev=document.activeElement;const back=document.createElement('div');back.className='dlg-back';
 const box=document.createElement('div');box.className='dlg';box.setAttribute('role','alertdialog');box.setAttribute('aria-modal','true');
 const h=document.createElement('h3');h.id='dlgT'+Date.now();h.textContent=T(o.title);box.setAttribute('aria-labelledby',h.id);box.append(h);
 if(o.body){const p=document.createElement('p');p.textContent=T(o.body);box.append(p)}
 let inp=null,sel=null,chk=null;
 if(o.field){const l=document.createElement('label');l.textContent=T(o.field);inp=document.createElement('input');inp.type='text';inp.maxLength=200;l.append(inp);box.append(l)}
 if(o.select){const l=document.createElement('label');l.textContent=T(o.select.label);sel=document.createElement('select');
  for(const[v,n]of o.select.options){const op=document.createElement('option');op.value=v;op.textContent=T(n);sel.append(op)}l.append(sel);box.append(l)}
 if(o.check){const l=document.createElement('label');l.className='chk';chk=document.createElement('input');chk.type='checkbox';l.append(chk,document.createTextNode(' '+T(o.check)));box.append(l)}
 if(o.sub){const p=document.createElement('p');p.className='hint';p.textContent=T(o.sub);box.append(p)}
 const bar=document.createElement('div');bar.className='dlg-btns';
 const no=document.createElement('button');no.type='button';no.textContent=T('Cancel');
 const ok=document.createElement('button');ok.type='button';ok.className=o.danger?'danger':'primary';ok.textContent=T(o.ok||'OK');
 bar.append(no,ok);
 if(o.alt){const b=document.createElement('button');b.type='button';b.textContent=T(o.alt);b.onclick=()=>done('alt');no.after(b)}
 box.append(bar);back.append(box);([...document.querySelectorAll('dialog[open]')].pop()||document.body).append(back); // an open dialog covers everything outside it
 const done=v=>{document.removeEventListener('keydown',key,true);back.remove();if(prev&&prev.focus)prev.focus();res(v&&(o.select||o.check)?{value:inp?inp.value.trim():'',select:sel?sel.value:undefined,check:chk?chk.checked:false}:v)};
 const key=e=>{if(e.key==='Escape'){e.preventDefault();e.stopPropagation();done(o.field?null:false)}
  else if(e.key==='Enter'&&(e.target===ok||e.target.tagName!=='BUTTON')){e.preventDefault();done(o.select||o.check?true:o.field?inp.value.trim():true)}
  else if(e.key==='Tab'){const f=[...box.querySelectorAll('input,select,button')];const i=f.indexOf(document.activeElement);
   if(e.shiftKey&&i<=0){e.preventDefault();f[f.length-1].focus()}else if(!e.shiftKey&&i===f.length-1){e.preventDefault();f[0].focus()}}};
 document.addEventListener('keydown',key,true);
 no.onclick=()=>done(o.field?null:false);ok.onclick=()=>done(o.select||o.check?true:o.field?inp.value.trim():true);
 back.onmousedown=e=>{if(e.target===back)done(o.field?null:false)};
 (inp||(o.danger?no:ok)).focus();
 })}
function confirmD(msg,danger){return dlg({title:msg,danger:danger!==false,ok:'OK'})}
function askD(title,body,field,sub){return dlg({title,body,field,sub,ok:'Ack'})}

// ---------- Tables on phones: each row becomes a card ----------
// For tables whose header is a full <th> row with at least three columns, label each cell with its column name (CSS lays it out as "column: value" on narrow screens).
// Tables are redrawn wholesale by script, so re-label after every content change; already-labelled rows are not processed again.
function cardify(){document.querySelectorAll('table:not(#monTbl)').forEach(t=>{
 const rows=t.rows;if(rows.length<2){t.classList.remove('cards');return}
 const h=rows[0];if(h.cells.length<3||![...h.cells].some(c=>c.tagName==='TH')||![...h.cells].every(c=>c.tagName==='TH')){t.classList.remove('cards');return}
 const names=[...h.cells].map(c=>c.textContent.replace(/[▲▼]/,'').trim());
 for(let i=1;i<rows.length;i++){const r=rows[i];if(r.dataset.cd)continue;r.dataset.cd=1;
  if(r.cells.length!==names.length)continue;
  [...r.cells].forEach((c,j)=>{if(c.tagName==='TD'&&names[j])c.dataset.l=names[j]})}
 t.classList.add('cards')})}

// ---------- Accessibility gaps: unnamed inputs, empty headers, and scrollable regions in script-generated tables ----------
function a11yFix(){
 document.querySelectorAll('.scroll:not([tabindex])').forEach(e=>{e.tabIndex=0;e.setAttribute('role','region');if(!e.getAttribute('aria-label'))e.setAttribute('aria-label',T('Scrollable table'))});
 document.querySelectorAll('th:empty').forEach(e=>{const s=document.createElement('span');s.className='sr';s.textContent=T('Action');e.append(s)});
 const field='input:not([type=hidden]),select,textarea';
 document.querySelectorAll('label:not([for])').forEach(l=>{if(l.querySelector('input,select,textarea'))return;const n=l.nextElementSibling;
  if(n&&n.id&&n.matches(field)){l.htmlFor=n.id;return} // the field itself follows: a click on its name focuses it, too
  const c=n&&n.querySelector(field);
  if(c&&l.textContent.trim()&&!c.getAttribute('aria-label')&&!(c.labels&&c.labels.length))c.setAttribute('aria-label',l.textContent.trim())});
 document.querySelectorAll('input:not([type=hidden]):not([aria-label]):not([aria-labelledby]),select:not([aria-label]):not([aria-labelledby]),textarea:not([aria-label]):not([aria-labelledby])').forEach(e=>{
  if(e.labels&&e.labels.length)return;
  let n=e.title||'';
  if(!n){const tr=e.closest('tr');
   if(tr){const first=[...tr.cells].find(c=>!c.contains(e)&&c.textContent.trim());const cell=e.closest('td,th');const hd=tr.closest('table').rows[0];
    const col=cell&&hd&&hd!==tr?hd.cells[cell.cellIndex]:null;
    n=[col&&col.textContent.trim(),first&&first.textContent.trim().slice(0,30)].filter(Boolean).join(' · ')}
   else if(e.tagName==='SELECT'&&e.options[0])n=e.options[0].text;
   else n=e.placeholder||''}
  if(!n){const l=e.closest('div')&&e.closest('div').previousElementSibling,pt=e.previousSibling&&e.previousSibling.nodeType===3?e.previousSibling.textContent.replace(/[≥≤,;:\uff0c\uff1b\uff1a\u3001]/g,' ').trim().split(/\s+/).slice(-3).join(' '):'';
   n=[l&&l.tagName==='LABEL'?l.textContent.trim():'',pt].filter(Boolean).join(' ')}
  if(n)e.setAttribute('aria-label',n)})}
(()=>{let q=0;const m=document.body;
 new MutationObserver(()=>{if(q)return;q=requestAnimationFrame(()=>{q=0;cardify();a11yFix()})}).observe(m,{childList:true,subtree:true});cardify();a11yFix()})();

// ---------- Status dots, toasts ----------
// Save, copy, and errors all use the bottom-right toast instead of alert; errors stay longer.
function toast(msg,kind){const el=document.createElement('div');el.className='toast'+(kind==='bad'?' bad':'');el.textContent=msg;
 const box=$('toasts');box.append(el);while(box.children.length>4)box.firstChild.remove();
 setTimeout(()=>{el.classList.add('out');setTimeout(()=>el.remove(),220)},kind==='bad'?6000:2800)}

// ---------- Command palette (Ctrl/Cmd+K): jump to pages, run common actions, search logs by device or keyword ----------
const PAGES=[['mon','Monitor','Live'],['incidents','Monitor','Incidents'],['history','Monitor','History'],['rules','Monitor','Log rules'],
 ['notify','Monitor','Notifications',1],['monitored','Monitor','Port traffic',1],['ports','Monitor','SNMP probe',1],['system','System','Overview'],['receive','System','Receive'],['archive','System','Archive'],['backup','System','Backup'],['users','System','Accounts',1],['audit','System','Audit',1]];
let PAL={sel:0,items:[],hosts:[],at:0};
function palBuild(q){const ql=q.trim().toLowerCase(),out=[],go=h=>()=>{location.hash='#'+h};
 const has=(...xs)=>!ql||xs.some(x=>String(x).toLowerCase().includes(ql));
 for(const[id,g,n,adm]of PAGES)if((!adm||ME.role==='admin')&&has(n,g,id))out.push({n,g,run:go(id)});
 if(ME.role!=='viewer'){
  if(has('New rule','Rule'))out.push({n:'New rule',g:'Action',run:()=>{location.hash='#rules';openWiz()}})}
 if(has('Change password','Password'))out.push({n:'Change password',g:'Action',run:()=>{location.hash='#system'}});
 if(has('Sign out','Sign out','logout'))out.push({n:'Sign out',g:'Action',run:logout});
 if(ql){const seen=new Set();
  for(const h of PAL.hosts)if(h&&!seen.has(h)&&h.toLowerCase().includes(ql)&&seen.size<6){seen.add(h);out.push({n:h,g:'Devices',run:()=>{location.hash='#mon';$('host').value=h;$('q').value='';loadLogs()}})}
  out.push({n:LBF('Search logs for “{1}”',q.trim()),g:'Search',run:()=>{location.hash='#mon';$('q').value=q.trim();$('host').value='';loadLogs()}})}
 return out}
function palRender(){PAL.items=palBuild($('palQ').value);PAL.sel=Math.min(PAL.sel,Math.max(0,PAL.items.length-1));
 $('palList').innerHTML=PAL.items.map((x,i)=>`<div class="pi" role="option" id="pi${i}" aria-selected="${i===PAL.sel}" data-click="palPick" data-arg="${i}"><span>${esc(x.n)}</span><span class="g">${esc(x.g)}</span></div>`).join('')||'<div class="lempty">Nothing matches</div>';
 $('palQ').setAttribute('aria-activedescendant',PAL.items.length?'pi'+PAL.sel:'');
 const cur=$('pi'+PAL.sel);if(cur)cur.scrollIntoView({block:'nearest'})}
async function openPalette(){const d=$('pal');if(!d.open)d.showModal();$('palQ').value='';PAL.sel=0;palRender();
 if(Date.now()-PAL.at>60000){PAL.at=Date.now();try{PAL.hosts=(await get('/api/v1/sources')).map(x=>x.host||x.source)}catch(e){}palRender()}}
function palPick(i){const x=PAL.items[i];if(!x)return;$('pal').close();x.run()}
$('palQ').addEventListener('input',()=>{PAL.sel=0;palRender()});
$('palQ').addEventListener('keydown',e=>{const n=PAL.items.length;
 if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();if(n){PAL.sel=(PAL.sel+(e.key==='ArrowDown'?1:n-1))%n;palRender()}}
 else if(e.key==='Enter'){e.preventDefault();palPick(PAL.sel)}});
$('pal').addEventListener('click',e=>{if(e.target===$('pal'))$('pal').close()});

// ---------- Keyboard: Ctrl/Cmd+K command palette, / focuses search ----------
document.addEventListener('keydown',e=>{
 if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'){e.preventDefault();if(!document.body.classList.contains('forcepw'))openPalette();return}
 const typing=/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)||e.target.isContentEditable;
 if(typing||e.ctrlKey||e.metaKey||e.altKey||document.querySelector('dialog[open]'))return;
 if((location.hash||'#mon')==='#mon'){
  const rows=[...$('logs').querySelectorAll('.lrow')];
  if(e.key==='j'||e.key==='k'){const i=rows.indexOf(document.activeElement.closest&&document.activeElement.closest('.lrow')),n=e.key==='j'?i+1:(i<0?0:i-1);if(rows[n]){e.preventDefault();rows[n].setAttribute('tabindex','0');rows[n].focus();rows[n].scrollIntoView({block:'nearest'})}return}
  if(e.key==='p'){$('follow').checked=!$('follow').checked;$('follow').dispatchEvent(new Event('change',{bubbles:true}));toast($('follow').checked?'Live scrolling resumed':'Paused','ok');return}
  if(e.key==='Escape'){const o=$('logs').querySelector('.lrow.open');if(o)toggleLog(+o.id.slice(2));else{closeRepeats();updateHold()}return}
 }
 if(e.key==='/'){e.preventDefault();const h=(location.hash||'#mon').slice(1);if(h==='history')$('hQ').focus();else{if(h!=='mon')location.hash='#mon';$('q').focus()}}
});

// ---------- System page: save results all use toasts; alert becomes a toast ----------
window.alert=m=>toast(String(m),'bad');
(()=>{const ok=/sent|saved|applied|restored|cleared|effective|created|complete/i;document.querySelectorAll('#p-system .hint[id$="Msg"]').forEach(el=>{
 new MutationObserver(()=>{const t=el.textContent.trim(),src=window.LB?LB.source(el):t;if(t)toast(t,ok.test(src)?'':'bad')}).observe(el,{childList:true,characterData:true,subtree:true})})})();

async function loadDigest(){try{const d=await get('/api/v1/notify/digest');
 if($('dg_on'))$('dg_on').checked=!!d.enabled;
 if($('dg_wait'))$('dg_wait').value=d.wait_sec??15;
 if($('dg_int'))$('dg_int').value=d.interval_sec??60;
 if($('dg_st')&&d.stats)$('dg_st').textContent=d.stats.received?LBF('Collapsed {1} of {2} alerts',d.stats.collapsed,d.stats.received):''}catch(e){}}
async function saveDigest(){try{
 const body={enabled:!!$('dg_on').checked,wait_sec:+$('dg_wait').value||0,interval_sec:+$('dg_int').value||60};
 await send('PUT','/api/v1/notify/digest',body);toast('Digest settings saved');loadDigest()}catch(e){toast(e.message,'bad')}}
