'use strict';
let ckSize=10,ckVisible=[],ckScroll=null,ckGroups=[],ckProcessing=false;
const ckPicked=new Map();
const ckIdentity=x=>x.store+'|'+x.meta.key;
function ckToggle(x){
  return `<label class="ck-pick" title="Select cookie"><input type="checkbox" data-pick="${x.i}" aria-label="Select ${esc(ckTitle(x))} on ${esc(x.meta.domain)}"></label>`;
}
function ckClear(){
  ckGroups=[];ckPicked.clear();ckScroll=0;
  if($('#ck-selection'))ckSelection();
}
function ckSelection(){
  const count=ckPicked.size,bar=$('#ck-selection');
  if(!bar)return;
  $('#ck-list').classList.toggle('ck-selecting',!!count);
  all('[data-pick]').forEach(c=>{
    const x=ck?.rows[+c.dataset.pick];c.checked=!!x&&ckPicked.has(ckIdentity(x));
  });
  bar.innerHTML=count?`<b class="mint">${count} selected</b><button class="link" data-action="ck-bulk-all">Select all <small>(${ckVisible.length} on page)</small></button>${button('ck-bulk-cancel','Cancel','x')}${button('ck-bulk-review','Remove selected','trash-2','ck-delete')}`:
    '<small>'+($('#ck-mode').value==='By site'?'Open a site to select cookies.':'Hover over a cookie to select it.')+'</small>';
}
document.addEventListener('change',e=>{
  if(!e.target.matches('[data-pick]'))return;
  const x=ck.rows[+e.target.dataset.pick];
  if(e.target.checked)ckPicked.set(ckIdentity(x),x);else ckPicked.delete(ckIdentity(x));
  ckSelection();
});
function ckReviewGroups(){
  const groups=new Map();
  for(const x of ckPicked.values()){
    if(!groups.has(x.store))groups.set(x.store,[]);
    groups.get(x.store).push(x);
  }
  ckGroups=[...groups.values()];
  modal('Review selected cookies',`<p>${ckPicked.size} selected on this page. Removing cookies may sign you out or reset advertising choices. This cannot be undone.</p>
    ${ckGroups.length>1?'<p class="gold">Confirm each source separately. Remove live cookies first, before closing the browser.</p>':''}
    ${ckGroups.map((rows,i)=>`<div class="ck-step"><h3>${esc(rows[0].label)} · ${rows[0].live?'Live':'Saved'}</h3>
      <div class="ck-review">${rows.map(x=>`<div><b>${esc(x.meta.domain)}</b> · ${esc(ckTitle(x))} ${x.meta.partition?' · '+esc(x.meta.partition):''}${x.rating.purpose==='Privacy choice'?' · Privacy choice':''}</div>`).join('')}</div>
      <div id="ck-group-${i}">Checking profile…</div></div>`).join('')}
    ${button('close','Back to selection','chevron-left')}`);
  const session=ckGroups;
  async function update(){
    if(ckGroups!==session||!$('#detail').open||!$('#ck-group-0')||ckProcessing)return;
    for(const [i,rows] of session.entries()){
      const host=$('#ck-group-'+i);
      if(!host)return;
      try{
        const check=await call('cookieBatchState',{store:rows[0].store});
        if(ckProcessing||!host.isConnected)return;
        const state=!check.ready?'missing':check.running?'running':'ready';
        if(host.dataset.state===state)continue;
        host.dataset.state=state;
        host.innerHTML=!check.ready?esc(check.detail):check.running?
          `<p class="gold">Close ${esc(rows[0].label.split(' · ')[0])} normally. Waiting for all its windows and background processes to exit…</p>`:
          `<button class="btn ck-delete" data-action="ck-bulk-confirm" data-group="${i}">Remove ${rows.length} ${rows[0].live?'live':'saved'} ${rows.length===1?'cookie':'cookies'}</button>`;
      }catch(e){host.textContent=e.message}
    }
    setTimeout(update,1700);
  }
  update();
}
async function ckBatch(name,b){
  if(ckProcessing)return;
  if(name==='ck-bulk-all'){
    for(const x of ckVisible)ckPicked.set(ckIdentity(x),x);
    return ckSelection();
  }
  if(name==='ck-bulk-cancel'){ckClear();return refreshCookies(true)}
  if(name==='ck-bulk-review')return ckReviewGroups();
  if(name!=='ck-bulk-confirm')return;
  const rows=ckGroups[+b.dataset.group],session=ckGroups;
  if(!rows?.length||!rows.every(x=>ckPicked.get(ckIdentity(x))===x))return;
  ckProcessing=true;
  try{
    const picks=rows.map(x=>({key:x.meta.key,token:x.token}));
    const answer=await call('cookieBatch',{store:rows[0].store,picks});
    if(view!=='cookies'||session!==ckGroups)return toast(answer.message);
    for(const x of rows)if(answer.removed.includes(x.meta.key))ckPicked.delete(ckIdentity(x));
    ckSelection();
    if($('#detail').open)modal('Removal result',`<p>${esc(answer.message)}</p>${ckPicked.size?'<p>'+ckPicked.size+' still selected. Cancel to clear the selection and refresh the list.</p>':''}${button('close','Done','check','primary')}`);
    else toast(answer.message);
    if(!ckPicked.size)await refreshCookies(true);
    else if(answer.removed.length){
      ck.rows=ck.rows.filter(x=>!rows.includes(x)||!answer.removed.includes(x.meta.key)).map((x,i)=>({...x,i}));
      for(const x of ck.rows)if(ckPicked.has(ckIdentity(x)))ckPicked.set(ckIdentity(x),x);
      ckRender();
    }
  }finally{ckProcessing=false}
}
