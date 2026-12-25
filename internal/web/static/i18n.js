// Logbell interface languages and colour theme.
// English is the source language: the markup and scripts are written in English and every other language is
// a dictionary keyed by the English text (lang/<code>.js). Text nodes and placeholder / title / aria-label are
// translated as the page changes; sentences with variables are built with LB.f("... {1} ...", value).
// Raw data (log lines, names typed by users) is marked translate="no" or sits in code / pre and is left alone.
(function(){
const LANGS={en:"English",zh:"中文",es:"Español",fr:"Français",pt:"Português",de:"Deutsch",ru:"Русский",ja:"日本語",ko:"한국어",
 id:"Bahasa Indonesia",vi:"Tiếng Việt",ar:"العربية",hi:"हिन्दी",bn:"বাংলা",ur:"اردو",tr:"Türkçe",th:"ไทย"};
const HTML_LANG={zh:"zh-CN",pt:"pt-BR"};
const RTL=["ar","ur"];
let lang=localStorage.getItem("logbell.lang.manual"); // only a manual choice is remembered; the system language is never followed
if(!Object.prototype.hasOwnProperty.call(LANGS,lang))lang="en";
const PACKS={};
window.LB_PACK=(code,dict)=>{PACKS[code]=dict};
// Loaded while the page is still parsing, so the dictionary is ready before the first script that needs it.
if(lang!=="en")document.write('<script src="/lang/'+lang+'.js"></scr'+'ipt>');
const has=(o,k)=>Object.prototype.hasOwnProperty.call(o,k);
const dict=()=>PACKS[lang]||{};
const lookup=k=>has(dict(),k)?dict()[k]:null;
// parts translates names joined with " / " (a name may itself contain " / ", so longer names are tried first).
// Every segment must be a known name: translating some of them would mangle a sentence such as "Idle / Active / Down".
function parts(a){
 if(!a.length)return [];
 for(let n=a.length;n>0;n--){const w=lookup(a.slice(0,n).join(" / "));
  if(w!==null){const rest=parts(a.slice(n));if(rest)return [w,...rest]}}
 return null}
function tr(s){
 if(lang==="en"||!s)return s;
 const t=s.trim();if(!t)return s;
 const e=lookup(t);if(e!==null)return s.replace(t,()=>e);
 if(t.includes(" / ")){const p=parts(t.split(" / "));if(p)return s.replace(t,()=>p.join(" / "))}
 return s;
}
function f(key,...args){const e=lookup(key),s=(e===null?key:e).replace(/\{(\d+)\}/g,(m,n)=>n>0&&n<=args.length?String(args[n-1]):m);
 return e===null?s.replace(/(^|[^\d.,])1 (default rule|day|device|port|problem|rule|channel|alert|hour|minute|second|log)s( are)?\b/g,(m,a,w,are)=>a+'1 '+w+(are?' is':'')):s} // English only: "1 port", not "1 ports"

const orig=new WeakMap(); // text node -> English source
const SKIP=/^(SCRIPT|STYLE|CODE|PRE|TEXTAREA)$/;
const skipped=n=>SKIP.test(n.tagName)||n.getAttribute("translate")==="no";
function node(n){
 if(n.nodeType===3){const p=n.parentElement;if(p&&p.closest('[translate="no"],code,pre,textarea,script,style'))return;
  const v=tr(n.nodeValue);if(n.nodeValue!==v){orig.set(n,n.nodeValue);n.nodeValue=v}return}
 if(n.nodeType!==1||skipped(n))return;
 for(const k of ["placeholder","title","aria-label"])if(n.hasAttribute(k)){const a=n.getAttribute(k),v=tr(a);if(a!==v)n.setAttribute(k,v)}
 for(const c of n.childNodes)node(c);
}
function apply(root){if(lang!=="en"){node(root||document.body);document.title=tr(document.title)}mo.takeRecords()}
const mo=new MutationObserver(ms=>{for(const m of ms){
 if(m.type==="characterData")node(m.target);else for(const n of m.addedNodes)node(n)}mo.takeRecords()});
if(lang!=="en")mo.observe(document.documentElement,{childList:true,subtree:true,characterData:true});
// dialog text
const _a=window.alert.bind(window),_c=window.confirm.bind(window);
window.alert=m=>_a(tr(String(m)));window.confirm=m=>_c(tr(String(m)));
// source returns the English text of an element whose text may have been translated
function source(el){let s="";const w=document.createTreeWalker(el,NodeFilter.SHOW_TEXT);for(let n=w.nextNode();n;n=w.nextNode())s+=orig.has(n)?orig.get(n):n.nodeValue;return s.trim()}
// theme: five colour themes, same names as vyos-sflow; choice kept per browser, default gray
const THEMES=["light","gray","slate","navy","black"];
let theme=localStorage.getItem("logbell.theme");if(!THEMES.includes(theme))theme="gray";
function setTheme(t){if(THEMES.includes(t)){theme=t;localStorage.setItem("logbell.theme",t)}document.documentElement.dataset.theme=theme;document.querySelectorAll("[data-lb-theme] button").forEach(b=>b.setAttribute("aria-pressed",b.dataset.theme===theme?"true":"false"))}
setTheme();
document.documentElement.lang=HTML_LANG[lang]||lang;
document.documentElement.dir=RTL.includes(lang)?"rtl":"ltr";
function setLang(l){if(!has(LANGS,l))l="en";localStorage.setItem("logbell.lang.manual",l);location.reload()}
window.LB={tr,f,source,setLang,setTheme,get theme(){return theme},THEMES,get lang(){return lang},LANGS:Object.keys(LANGS),apply};
// language switch control: elements with data-lb-switch
function mount(){document.querySelectorAll("[data-lb-switch]").forEach(el=>{
 el.innerHTML='<select id="lbLang" title="Language" aria-label="Language" translate="no">'+Object.entries(LANGS).map(([c,n])=>'<option value="'+c+'">'+n+'</option>').join("")+'</select>';
 const l=el.querySelector("#lbLang");l.value=lang;l.onchange=()=>setLang(l.value)});
 document.querySelectorAll("[data-lb-theme]").forEach(el=>{
  const dots={"light":"#ffffff","gray":"#dfe9e2","slate":"#46505e","navy":"#162544","black":"#000000"};
  el.innerHTML='<span class="theme-dots" role="group" aria-label="Theme">'+THEMES.map(t=>'<button type="button" data-theme="'+t+'" title="'+t+'" aria-label="'+t+'" style="background:'+dots[t]+'"></button>').join("")+'</span>';
  el.querySelectorAll("button").forEach(b=>b.onclick=()=>setTheme(b.dataset.theme))});
 setTheme();apply()}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",mount);else mount();
})();
