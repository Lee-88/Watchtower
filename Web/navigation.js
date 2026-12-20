'use strict';
// Store the view state in this window's memory. No searches or addresses go into the URL.
const navSteps=[],navFields=['ck-mode','ck-search','ck-risk','level','from','to','search','end-at','port-type','port-search','pa-search','advisory-search','advisory-filter'];
let navStarted=false,navRestoring=false,navBefore=null,navTyped='',navIndex=0,navStamp=0,navScroll=null;
function navCapture(){
  const fields={};
  for(const id of navFields){
    const el=document.getElementById(id);
    if(el)fields[id]=[el.value,el.getAttribute('step')];
  }
  return {view,fields,query:{...query},seconds,until,top:$('main').scrollTop,
    cookies:view==='cookies'?{store:ckStore,page:ckPage,size:ckSize,scroll:$('#ck-scrollbox')?.scrollTop||0}:null,
    pulse:view==='pulse'?[paFilter,paPage]:null,hardware:view==='hardware'?[hwScope,hwHours]:null,
    ports:view==='ports'?portMode:null,adv:view==='advisories'?cisaOffset:null};
}
function navRemember(previous){
  if(!navStarted||navRestoring)return;
  const entry=previous||navCapture();
  navSteps.push(entry);
  if(navSteps.length>60)navSteps.shift();
  history.pushState({watchtower:++navIndex},'');
  navBefore=null;navTyped='';
  queueMicrotask(navTitle);
}
function navTitle(){
  const parent=$('#crumb'),sub=$('#nav-child');
  const mode=$('#ck-mode')?.value;
  let child='';
  if(view==='cookies')child=[mode,$('#ck-risk')?.value,$('#ck-search')?.value?'Search':'',ckPage?'Page '+(ckPage+1):''].filter(Boolean).join(' · ');
  else if(view==='hardware')child=[hwScope!=='all'?'Selected drive':'',hwHours!==24?hwRange(hwHours):''].filter(Boolean).join(' · ');
  else if(view==='pulse')child=paFilter!=='all'?cap(paFilter):$('#pa-search')?.value?'Search':'';
  else if(view==='ports')child=$('#port-search')?.value?'Search':portMode!=='network'?$('#port-type')?.selectedOptions[0]?.textContent:'';
  else if(view==='advisories')child=$('#advisory-search')?.value?'Search':$('#advisory-filter')?.value!=='all'?'Filtered':'';
  else if(query.offset)child='Page '+(query.offset/150+1);
  else if(query.text||query.start||query.end||query.level!==(view==='connections'?'active':''))child='Filtered';
  else if(until||seconds!==(view==='traffic'?3600:300))child=periods.find(p=>p[0]===seconds)?.[1]||'History';
  sub.textContent=child||'';sub.title=sub.textContent;
  const disabled=!navSteps.length;
  $('#nav-back').disabled=disabled;parent.disabled=disabled;
  parent.title=disabled?'Current view':'Back to '+titles[navSteps.at(-1).view][1];
}
function navRestoreFields(s){
  if(!s)return;
  for(const [id,[value,step]] of Object.entries(s.fields)){
    const el=document.getElementById(id);
    if(el){if(step)el.step=step;el.value=value}
  }
  if(s.cookies){
    ckStore=s.cookies.store;ckPage=s.cookies.page;ckSize=s.cookies.size;ckScroll=s.cookies.scroll;
    $('#ck-size').value=String(ckSize);
  }
  if(s.pulse)[paFilter,paPage]=s.pulse;
  if(s.hardware)[hwScope,hwHours]=s.hardware;
  if(s.ports)portMode=s.ports;
  if(s.adv!=null)loadCatalog(s.adv);
  navScroll={generation,top:s.top};
}
function navFinish(){
  if(navScroll?.generation===generation){
    $('main').scrollTop=navScroll.top;navScroll=null;
  }
}
function navGo(native=false){
  if(ckProcessing)return;
  if($('#detail').open){
    $('#detail').close();
    if(native)history.pushState({watchtower:navIndex},'');
    return;
  }
  if(!navSteps.length)return;
  if(!native){
    const at=navStamp;
    history.back();
    setTimeout(()=>{if(at===navStamp)navGo(true)},280);
    return;
  }
  navStamp++;
  const prior=navSteps.pop();
  navRestoring=true;
  try{navigate(prior.view,'',prior)}finally{navRestoring=false;navTyped='';navBefore=null;navTitle()}
}
window.addEventListener('popstate',()=>{navStamp++;navGo(true)});
document.addEventListener('DOMContentLoaded',()=>{
  $('#nav-back').innerHTML=icon('chevron-left');
  $('#nav-back').onclick=$('#crumb').onclick=()=>navGo();
  history.scrollRestoration='manual';
});
window.addEventListener('keydown',e=>{
  if(e.key==='BrowserBack'||(e.altKey&&e.key==='ArrowLeft')){e.preventDefault();if(!e.repeat)navGo()}
},true);
let mouseAt;
window.addEventListener('mousedown',e=>{if(e.button===3){mouseAt=navStamp;e.preventDefault()}},true);
window.addEventListener('mouseup',e=>{
  if(e.button!==3)return;
  e.preventDefault();
  const at=mouseAt??navStamp;mouseAt=null;
  setTimeout(()=>{if(at===navStamp)navGo()},140);
},true);
document.addEventListener('click',e=>{
  const el=e.target.closest('button');
  if(!el||el.disabled)return;
  const a=el.dataset.action;
  if(el.dataset.period||['ck-choice','ck-watched','ck-return','ck-soon','ck-site','ck-next','ck-prev','ck-source',
    'pa-next','pa-prev','pa-filter','hw-drive','hw-range','scope','catalog-next','catalog-prev','prev','next','now'].includes(a))navRemember();
},true);
function navPrepare(e){
  if(navFields.includes(e.target.id)||e.target.matches('#ck-source,#ck-size'))navBefore=navCapture();
}
document.addEventListener('pointerdown',navPrepare,true);
document.addEventListener('focusin',navPrepare,true);
document.addEventListener('focusout',()=>{navTyped=''});
document.addEventListener('input',e=>{
  const id=e.target.id;
  if(!navFields.includes(id)&&id!=='ck-source'&&id!=='ck-size')return;
  if(navTyped!==id||e.target.tagName==='SELECT')navRemember(navBefore);
  navTyped=id;
  setTimeout(()=>{navBefore=navCapture();navTitle()},0);
},true);
