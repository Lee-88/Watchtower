'use strict';
// The selected disk cookie is kept separate from the browser's live removal key.
const ckBrowsers={
  Chrome:{address:'chrome://extensions/',source:'Chromium'},
  Edge:{address:'edge://extensions/',source:'Edge'},
  Firefox:{address:'about:debugging#/runtime/this-firefox',source:'Firefox'},
  Brave:{address:'brave://extensions/',source:'Brave'}
};
let ckGuide=null;
function ckSummary(t){
  return `<div class="ck-target"><small>Selected cookie · ${esc(t.label)}</small><b>${esc(t.domain)}</b><code>${esc(t.name||'(unnamed)')}</code>${t.partition?'<small>Context · '+esc(t.partition)+'</small>':''}</div>`;
}
function ckBrowser(label){
  const family=label?.split(' ')[0];
  return family==='Chromium'?'Chrome':Object.hasOwn(ckBrowsers,family)?family:'';
}
function ckManual(t,ff){
  return `<details class="ck-alt"><summary>Remove without an add-on</summary>
    <p>In the same browser profile, use a tab where this site is already open. Press <b>F12</b> and select <b>${ff?'Storage':'Application'}</b> (under » if hidden).</p>
    <p>Expand <b>Cookies</b> and select <b>${esc(t.domain)}</b>. Find <b>${esc(t.name||'(unnamed)')}</b> in the Name column. Confirm the domain and context, then right-click just that row and choose <b>Delete</b>. Leave other rows alone.</p>
    <p>If you cannot identify one matching row, stop. Avoid “Clear all”. Cookie values can contain sign-in details, so keep them private. After closing the browser, choose Check now in Watchtower to refresh saved records.</p></details>`;
}
function ckAlive(g){
  return g===ckGuide&&view==='cookies'&&$('#detail').open&&!!$('#ck-connection');
}
async function ckBegin(t,family){
  const g=ckGuide={target:t,family,checking:false,matches:[]};
  const title=t?'Remove cookie':'Connect a browser';
  if(!family&&t){
    modal(title,ckSummary(t)+'<p>Watchtower cannot connect to this browser directly. Use the browser’s own controls to remove this cookie.</p>'+ckManual(t,/waterfox|librewolf|zen/i.test(t.label)));
    return;
  }
  family=g.family=family||'Chrome';
  const ff=family==='Firefox',browser=ckBrowsers[family];
  const selector=t?'':`<div class="segment">${Object.keys(ckBrowsers).map(k=>`<button class="${k===family?'selected':''}" data-action="ck-family" data-browser="${k}">${k}</button>`).join('')}</div>`;
  modal(title,selector+(t?ckSummary(t):'')+'<div id="ck-connection" class="stack"><p>Checking '+family+'…</p></div>');
  const setup=await call('cookieSetup',{family});
  if(!ckAlive(g))return;
  const enabled=setup.enabled;
  $('#ck-connection').innerHTML=`<div id="ck-ready"></div>
    ${t?ckManual(t,ff):''}
    <div id="ck-instructions" class="stack">
      ${enabled?'<p class="mint">✓ Step 1 complete · Watchtower is ready on this PC.</p>':`<div class="ck-step"><h3>1 · Allow ${family} to connect</h3>
      <p>Choose this version of Watchtower to receive cookie details from the browser. This step alone does not install the add-on or delete anything.</p>
      ${button('ck-allow','Connect Watchtower '+esc(appVersion),'waypoints','primary')}</div>`}
      <p>Saved cookies can be removed directly from their details with the browser closed. Live access is optional.</p>
      <div class="ck-step ${enabled?'':'ck-later'}"><h3>Already using the add-on?</h3>
        <p>In ${ff?'Firefox press <b>Ctrl+Shift+A</b> and select Extensions':'the extensions manager'}, turn <b>Watchtower Cookie Monitor</b> off and back on. The connected profile will appear here.</p>
      </div>
      <details class="ck-alt ${enabled?'':'ck-later'}"><summary>First-time setup for live access</summary>
      <div class="ck-step ${enabled?'':'ck-later'}"><h3>2 · Open the extensions page in ${family}</h3>
        <p>Use the same profile${t?' as '+esc(t.label):''}. Copy this address, open a new tab in ${family}, paste it into the address bar and press Enter.</p>
        <div class="ck-copy"><code>${browser.address}</code>${button('ck-address','Copy address','copy')}</div>
      </div>
      <div class="ck-step ${enabled?'':'ck-later'}"><h3>3 · Add Watchtower to ${family}</h3>
        <p>${ff?'First copy the file path below. In Firefox click <b>Load Temporary Add-on…</b>.':'Copy the folder path below. In your browser turn on <b>Developer mode</b>, then click <b>Load unpacked</b>.'}
        Paste with <b>Ctrl+V</b> in the <b>${ff?'File name':'Folder'}</b> box in the window that opens. Click <b>${ff?'Open':'Select Folder'}</b>.</p>
        <div class="ck-copy"><code>${esc(setup.location)}</code>${button('ck-path',ff?'Copy file path':'Copy folder path','copy')}</div>
        <p>${ff?'In <b>about:addons</b>, open Watchtower Cookie Monitor → Permissions and allow website access. Repeat the temporary install after restarting Firefox. ':''}The add-on can read and remove cookies. Only metadata is sent to Watchtower on this PC.</p>
      </div>
      <small>If the browser prevents installation, leave its restrictions in place.</small></details>
    </div>
    <div class="row">${button('ck-retry','Check connection','refresh-cw')}${t?button('ck-back','Back to details','chevron-left'):enabled?button('ck-disable','Disconnect all browsers','x'):''}</div>
    ${t?'':'<small>To uninstall, disconnect here and remove the extension in each browser.</small>'}`;
  await ckCheck(g);
}
async function ckCheck(g){
  if(!ckAlive(g)||g.checking)return;
  g.checking=true;
  try{
    const {target:t,family}=g;
    const sources=(ck?.stores||[]).filter(s=>(s.state==='Live'||s.state==='Combined')&&s.label.startsWith(ckBrowsers[family].source+' · '));
    const options=t?await call('cookieCandidates',{store:t.store,key:t.key}):[];
    if(!ckAlive(g))return;
    const area=$('#ck-ready');
    if(!area)return;
    const signature=JSON.stringify([options,sources.map(s=>s.id)]);
    if(signature===g.signature)return;
    g.signature=signature;g.matches=options;
    $('#ck-instructions').hidden=!!options.length||(!t&&!!sources.length);
    if(options.length){
      area.innerHTML=`<div class="stack"><h3 class="mint">Matching cookie found</h3>
      <p>Check the code by hovering over the Watchtower extension icon in ${family}. Choose the matching profile below. A final confirmation will appear.</p>
      ${options.map((o,i)=>`<div class="ck-copy"><span><b>${esc(o.label)}</b><small>${o.expires?'Expires '+ckDate(o.expires):'Session cookie'}</small></span><button class="btn ck-delete" data-action="ck-confirm" data-index="${i}">Remove cookie</button></div>`).join('')}
      <p class="gold">Removing a cookie can sign you out or reset an opt-out. The site may create it again.</p></div>`;
    }else if(sources.length){
      area.innerHTML=`<div class="ck-step"><b class="mint">Connected · ${esc(sources.map(s=>s.label).join(', '))}</b>
        ${t?'<p>No exact match in the connected profiles. The cookie may have expired or belong to a different profile. Click the extension in the original profile to refresh. No cookie was removed.</p>':''}
        ${sources.map(s=>`<button class="btn" data-action="ck-open-live" data-store="${esc(s.id)}">View ${esc(s.label)} cookies</button>`).join('')}</div>`;
    }else area.innerHTML=`<p class="gold">Waiting for ${family}. ${t?'Leave this window open. Watchtower will find your selection when the add-on connects.':'Follow these steps in the profile you want to connect.'}</p>`;
  }finally{g.checking=false}
}
async function ckDelete(t,live){
  const dialog=$('#detail');
  let result;
  try{result=await call('cookieRemove',{store:live.store,key:live.key})}catch(e){result=e.message}
  if(!dialog.open||view!=='cookies'||t!==ckSelected)return;
  if(result==='Removal cancelled.')return toast('Cancelled. No cookie was removed.');
  const success=result.startsWith('Browser confirmed removal.');
  modal(success?'Cookie removed':'Removal not confirmed',ckSummary({...t,label:live.label})+
    `<p>${esc(result)}</p>${success?'<p>Saved records can lag behind the browser. The site can set this cookie again.</p>':'<p>Check the live profile before trying again. Watchtower will not clear other cookies to resolve an ambiguous match.</p>'}
    ${!success&&t.row?.savedKey?button('ck-saved-fallback','Remove after closing browser','trash-2'):''}
    <div class="row"><button class="btn primary" data-action="ck-open-live" data-store="${esc(live.store)}">View live cookies</button>${button('close','Done','check')}</div>`);
  if(success&&!ck?.combined&&ckStore!==live.store)ckSwitch(live.store);
  else await refreshCookies(true);
}
async function ckRemovalAction(name,b){
  const g=ckGuide;
  switch(name){
    case 'ck-link':return ckBegin(null,ckBrowser(ck?.selected?.label));
    case 'ck-remove':return ckSelected.live?ckDelete(ckSelected,ckSelected):savedBegin(ckSelected);
    case 'ck-family':return ckBegin(null,b.dataset.browser);
    case 'ck-address':case 'ck-path':{
      const message=await call('cookieCopy',{family:g.family,part:name==='ck-path'?'path':'page'});
      b.textContent='Copied ✓';toast(message);return;
    }
    case 'ck-back':return ckDetail(g.target.row,g.target);
    case 'ck-open-live':$('#detail').close();ckFilter('');return ckSwitch(b.dataset.store);
    case 'ck-retry':await refreshCookies(true);await ckCheck(g);return toast('Connection checked.');
    case 'ck-confirm':return ckDelete(g.target,g.matches[+b.dataset.index]);
    case 'ck-allow':case 'ck-disable':{
      const message=await call('cookieLink',{enable:name==='ck-allow'});toast(message);
      if(!ckAlive(g))return;
      await refreshCookies(true);
      if(ckAlive(g))return ckBegin(g.target,g.family);
    }
  }
}
