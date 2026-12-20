'use strict';
let ck=null, ckPage=0, ckStore='', ckSelected=null, ckBusy=false;
const ckLevels=['High','Medium','Low','Unknown'],ckColors=['rose','gold','mint','muted'];
const ckDate=t=>t>0&&t<8640000000000000?new Date(t).toLocaleString():'Unavailable';
const ckTitle=x=>x.meta.name||'(unnamed)';
function ckExpiry(t){
  if(!t)return 'Session';
  let h=(t-Date.now())/3600000;
  return h<=0?'Expired':h<1?'< 1 hour':h<48?Math.ceil(h)+' hours':Math.ceil(h/24)+' days';
}
const ckBadge=r=>badge(({High:'high',Medium:'notice',Low:'ok'})[r]||'off',r);
function prepareCookies(){
  ckClear();ck=null;ckPage=0;ckStore='';ckSelected=null;ckGuide=null;
  $('#actions').innerHTML=button('ck-help','Privacy guide','circle-help')+button('ck-link','Optional live access','waypoints')+button('ck-scan','Check now','refresh-cw');
  $('#content').innerHTML=`<div class="stack ck-panel">
    <div id="ck-notices" hidden></div><div id="ck-summary" class="panel"><div class="pad">Checking profiles…</div></div>
    <div class="ck-grid"><div class="stack">
    <section class="panel">${panelHead('Cookie inventory','<span class="counter" id="ck-total"></span>','layers')}
      <div class="ck-filters">
      <select id="ck-source" aria-label="Browser profile"></select>
      <input class="input" id="ck-search" type="search" placeholder="Find a site, name or purpose" maxlength="128" aria-label="Filter cookies">
      <select id="ck-risk" aria-label="Privacy impact"><option value="">All impacts</option>${ckLevels.map(k=>'<option>'+k+'</option>').join('')}</select>
      <select id="ck-mode" aria-label="Cookie filter"><option value="">All cookies</option><option>By site</option><option>Advertising</option><option>Analytics</option><option>Privacy choice</option><option>Site function</option><option>Returning</option><option>Watching</option><option>Expiring soon</option><option>Newest</option></select>
      </div>
      <div id="ck-state"></div>
      <div class="ck-command"><div id="ck-selection"></div><label>Rows <select id="ck-size" aria-label="Cookies per page"><option>10</option><option>20</option><option>50</option><option>100</option><option>200</option></select></label></div>
      <div id="ck-list"></div>
    </section><section class="panel" id="ck-timeline"></section></div>
    <div class="stack"><section class="panel" id="ck-watch"></section><section class="panel" id="ck-profiles"></section><section class="panel" id="ck-intel"></section></div>
    </div></div>`;
  for(const sel of ['#ck-search','#ck-risk','#ck-mode'])$(sel).oninput=()=>{ckClear();ckPage=0;ckList()};
  $('#ck-size').value=String(ckSize);
  $('#ck-size').onchange=e=>{ckClear();ckSize=Number(e.target.value);ckPage=0;ckList()};
  $('#ck-source').onchange=e=>ckSwitch(e.target.value);
  if(!navRestoring)refreshCookies();
}
function ckSwitch(id){
  ckClear();
  ckStore=id;ckPage=0;ck=null;
  $('#ck-list').innerHTML='';$('#ck-summary').innerHTML='<div class="pad">Reading profile…</div>';
  refreshCookies();
}
async function refreshCookies(force=false){
  if(view!=='cookies'||ckBusy||ckPicked.size&&!force)return;
  const gen=generation,store=ckStore;
  ckBusy=true;
  try{
    const next=await call('cookieSnapshot',{store,version:force?0:ck?.revision||0});
    if(gen!==generation||store!==ckStore||next.unchanged||ckPicked.size)return;
    ck=next;ckStore=next.id;
    ck.rows=(ck.rows||[]).map((r,i)=>({...r,i}));
    ck.selected=ck.stores.find(x=>x.id===ck.id);
    const options=ck.stores.map(s=>`<option value="${esc(s.id)}">${esc(s.label)} · ${esc(s.state)}</option>`).join('')||'<option>No profile available</option>';
    if($('#ck-source').innerHTML!==options)$('#ck-source').innerHTML=options;
    $('#ck-source').value=ck.id;
    ckRender();navFinish();
    if(ckGuide&&ckAlive(ckGuide))await ckCheck(ckGuide);
  }catch(e){if(view==='cookies')toast(e.message,true)}
  finally{ckBusy=false;if(view==='cookies'&&(gen!==generation||store!==ckStore&&!ck))refreshCookies(true)}
}
function ckRender(){
  const review=$('#ck-notices');
  review.hidden=!ck.notices.length;
  review.innerHTML=ck.notices.length?'<div class="notice caution">'+icon('activity')+'<span>'+ck.notices.length+' privacy change(s) to review · watched, returning or missing preference cookies</span>'+button('ck-notices','Review','chevron-right')+'</div>':'';
  const s=ck.selected,rows=ck.rows,sites=new Set(rows.map(x=>x.meta.domain.replace(/^\./,''))).size;
  const counts=ckLevels.map(k=>rows.filter(x=>x.rating.level===k).length);
  const returned=rows.filter(x=>x.returned).length;
  $('#ck-summary').innerHTML=`<div class="ck-stats">${[['Cookies',rows.length,''],['Sites',sites,'blue'],['High impact',counts[0],'rose'],['Medium',counts[1],'gold'],['Low',counts[2],'mint'],['Unknown',counts[3],'muted']].map(([label,value,color])=>`<div><small>${label}</small><b class="${color}">${s?.ready?value.toLocaleString():'—'}</b></div>`).join('')}</div>
    <div class="ck-split">${counts.map((n,i)=>`<i style="flex:${n};background:var(--${ckColors[i]})"></i>`).join('')}</div>`;
  $('#ck-state').innerHTML=`<div class="ck-state">${badge(s?.state==='Live'?'ok':s?.ready?'blue':'notice',s?.state||'Waiting')} <span>${s?.reason?esc(s.reason):ck.combined?'Firefox · matching cookies shown once. Saved-only cookies may require closing Firefox.':s?.state==='Live'?'Browser events · session cookies may only appear here.':s?.ready?'Saved by your browser · select a cookie to remove it. No add-on needed. Session cookies may appear only in Live.':'Unavailable. Counts cannot be confirmed. Choose a different profile, close the browser and check again, or connect the add-on.'}</span></div>`;
  const soon=rows.filter(x=>x.meta.expires>Date.now()&&x.meta.expires<Date.now()+7*86400000&&(x.watch||x.rating.purpose==='Privacy choice'));
  const choices=rows.filter(x=>x.rating.purpose==='Privacy choice');
  $('#ck-watch').innerHTML=panelHead('Preference watch',button('ck-choice','Review','chevron-right'),'fingerprint')+`<div class="pad stack">
    <div class="ck-tiles"><button data-action="ck-return"><b class="gold">${s?.ready?returned:'—'}</b>Returned</button><button data-action="ck-soon"><b>${s?.ready?soon.length:'—'}</b>Due in 7 days</button><button data-action="ck-watched"><b class="mint">${s?.ready?rows.filter(r=>r.watch).length:'—'}</b>Watching</button></div>
    <p>${s?.ready?choices.length+' possible choice records. ':''}Watch for changes after opting out. A cookie returning does not establish that personalised ads resumed.</p>
    ${ck.missing?`<p class="gold">${ck.missing} watched record(s) absent at last check across profiles.</p>`:''}
    ${ck.saveError?'<p class="rose">Local watch history unavailable.</p>':''}
    </div>`;
  $('#ck-profiles').innerHTML=panelHead('Browser coverage','<span class="counter">'+ck.stores.filter(x=>x.ready).length+' / '+ck.stores.length+' sources</span>','monitor-dot')+
    `<div class="ck-scroll">${ck.stores.map(x=>`<button data-action="ck-source" data-store="${esc(x.id)}" title="${esc(x.reason||x.label)}" class="ck-profile ${s===x?'ck-current':''}"><span><b>${esc(x.label)}</b><small>${x.ready?x.count+(x.count===1?' record':' records'):x.reason?'Select for help':'No current count'} · ${x.at?time(x.at):'Checking'}</small></span>${badge(x.state==='Live'?'ok':x.ready?'blue':'notice',x.state)}</button>`).join('')}</div>
    <div class="chartfoot">Detected browsers or profiles · ${esc(ck.browsers.join(', ')||'None yet')}<br>Discovery every minute. Live and disk sources can overlap. Combined Firefox views group matching records. Session cookies may never be saved.${ck.discoveryError?' Discovery incomplete.':''}</div>`;
  $('#ck-intel').innerHTML=panelHead('Tracker intelligence','','book-open')+`<div class="pad stack"><p>${ck.count?'Disconnect · '+ck.count.toLocaleString()+' domains<br>Updated '+ckDate(ck.catalog):'Built-in name and domain rules. Add Disconnect categories for wider coverage.'}</p>${ck.catalog<0?'<p class="gold">Cached list unavailable.</p>':''}${button('ck-update',ck.count?'Refresh list':'Get tracker list','download')}<small>Optional · CC BY-NC-SA 4.0 · domain matching stays on this PC.</small></div>`;
  ckList();ckTimeline();
}
function ckList(){
  if(!ck)return;
  const term=$('#ck-search').value.trim().toLowerCase(),risk=$('#ck-risk').value,mode=$('#ck-mode').value;
  const match=ck.rows.filter(x=>{
    const m=x.meta,r=x.rating;
    if((risk&&r.level!==risk)||(term&&![m.domain,m.name,m.partition,r.purpose].some(t=>t.toLowerCase().includes(term))))return false;
    switch(mode){
      case 'Returning':return x.returned;
      case 'Watching':return x.watch;
      case 'Expiring soon':return m.expires>Date.now()&&m.expires<Date.now()+604800000&&(x.watch||r.purpose==='Privacy choice');
      case 'Newest':case 'By site':case '':return true;
      default:return mode===r.purpose;
    }
  }).sort((a,b)=>(mode==='Newest'?0:ckLevels.indexOf(a.rating.level)-ckLevels.indexOf(b.rating.level))||((b.meta.created||b.first)-(a.meta.created||a.first)));
  const grouped=mode==='By site',groups=new Map();
  if(grouped)for(const x of match){
    const host=x.meta.domain.replace(/^\./,'');
    if(!groups.has(host))groups.set(host,{...x,host,total:0});
    groups.get(host).total++;
  }
  const list=grouped?[...groups.values()]:match;
  const pages=Math.max(1,Math.ceil(list.length/ckSize));
  ckPage=Math.max(0,Math.min(ckPage,pages-1));
  $('#ck-total').textContent=ck.selected?.ready?list.length.toLocaleString()+(grouped?' sites':' matches'):'Unavailable';
  const oldTop=$('#ck-scrollbox')?.scrollTop||0;
  ckVisible=list.slice(ckPage*ckSize,(ckPage+1)*ckSize);
  const cells=ckVisible.map(x=>`<div class="ck-entry">${grouped?'':ckToggle(x)}<button class="ck-row"  data-action="${grouped?'ck-site':'ck-detail'}" data-i="${x.i}">
    <span><b>${esc(x.host||x.meta.domain)}</b><small>${grouped?x.total+' cookies':(x.watch?'★ ':'')+(x.returned?'↻ ':'')+(ck.combined?(x.live?'Live · ':'Saved · '):'')+esc(ckTitle(x))}</small></span>
    <span>${esc(x.rating.purpose)}</span><span>${ckBadge(x.rating.level)}</span><span class="ck-exp">${grouped?'Review':ckExpiry(x.meta.expires)}</span>${icon('chevron-right')}</button></div>`).join('');
  $('#ck-list').innerHTML=!ck.selected?.ready?empty('No current snapshot',ck.selected?.reason?'Use the guidance above and choose Check now.':'Close the browser normally, then choose Check now to read saved cookies.','monitor-dot'):!cells?empty('No matching records','Try another filter or profile.','search'):
   `<div class="ck-row ck-label"><span>Site · ${grouped?'count':'cookie'}</span><span>${grouped?'Top purpose':'Purpose'}</span><span>Impact</span><span class="ck-exp">${grouped?'':'Expires in'}</span></div><div id="ck-scrollbox" class="${ckSize>10?'ck-capped':''}">${cells}</div><div class="pagebar"><span>Page ${ckPage+1} of ${pages}</span><div class="row">${ckPage?button('ck-prev','Previous','chevron-left'):''}${ckPage+1<pages?button('ck-next','Next','chevron-right'):''}</div></div>`;
  if($('#ck-scrollbox'))$('#ck-scrollbox').scrollTop=ckScroll??oldTop;
  ckScroll=null;ckSelection();navTitle();
}
function ckTimeline(){
  const feed=ck.events.filter(x=>x.source===ck.id||x.source===ck.overlay);
  const bins=Array.from({length:30},()=>[0,0,0]);
  for(const e of feed){
    const b=29-Math.floor((Date.now()-e.at)/60000);
    if(bins[b])bins[b][e.kind==='Gone'?2:e.kind==='New'?0:1]++;
  }
  const peak=Math.max(1,...bins.map(a=>a.reduce((x,y)=>x+y,0)));
  $('#ck-timeline').innerHTML=panelHead('Recent activity','<small>30 minutes · 1 min per bar</small>','activity')+
    `<div class="ck-bars">${bins.map((a,i)=>`<div title="${29-i} min ago · ${a.join(' / ')}">${a.map((n,j)=>`<i style="height:${100*n/peak}%;background:var(--${['mint','blue','gold'][j]})"></i>`).join('')}</div>`).join('')}</div>
    <div class="chartfoot"><span class="mint">New</span> · <span class="blue">Changed / returned</span> · <span class="gold">Gone</span> · last 500 changes across profiles this session</div>
    ${feed.slice(0,8).map(e=>`<div class="ck-event"><time>${time(e.at)}</time><b class="${e.kind==='New'?'mint':e.kind==='Gone'?'gold':'blue'}">${e.kind}</b><span>${e.watch?'★ ':''}${esc(e.domain)} · ${esc(e.name)}</span></div>`).join('')||'<div class="pad muted">Waiting for changes. Existing records form the baseline.</div>'}`;
}
function ckDetail(x,saved){
  const m=x.meta,r=x.rating,live=saved?.live??x.live;
  ckSelected=saved||{store:x.store,key:m.key,revision:m.revision,watchStore:ck.id,domain:m.domain,name:m.name,partition:m.partition,label:x.label,live,row:x};
  const lines=[['Site scope',m.domain],['Cookie name',ckTitle(x)],['Available from',x.savedKey?'Browser and saved profile':live?'Browser':'Saved profile'],['Browser source',ckSelected.label],['Created',m.created?ckDate(m.created):'Not provided by browser'],['First observed',ckDate(x.first)],['Last return',x.returned?ckDate(x.returned):'None observed'],['Expiry',m.expires?ckDate(m.expires)+' · '+ckExpiry(m.expires):'Session · browser may restore it'],['Site context',m.partition||'No partition reported'],['Secure transport',m.secure?'Required':'Secure flag absent'],['Script access',m.httpOnly?'Restricted by HttpOnly':'HttpOnly absent'],['SameSite',m.sameSite]];
  modal('Cookie details',`<div class="row">${ckBadge(r.level)} <b>${esc(r.purpose)}</b></div><p>${esc(r.evidence)}</p>
    <div class="row">${button('ck-remove','Remove cookie','trash-2','ck-delete')}${button('ck-watch-one',x.watch?'Stop watching':'Watch changes','activity')}</div>
    <small>${live?'Watchtower will ask before removing this cookie.':'No add-on needed. Watchtower will check whether the browser must close before you can remove this cookie.'}</small>
    <div class="ck-details">${lines.map(([a,b])=>`<div><small>${a}</small><span>${esc(b)}</span></div>`).join('')}</div>
    <p>Impact estimates tracking potential. Security flags describe browser controls. Neither proves a cookie is harmful.</p>
    ${r.purpose==='Privacy choice'?'<p class="gold">Deleting this may undo a saved opt-out. Consider watching it instead.</p>':''}
    `);
}
function ckFilter(mode,term=''){
  ckClear();
  $('#ck-mode').value=mode;$('#ck-risk').value='';$('#ck-search').value=term;ckPage=0;ckList();
}
async function cookieAction(name,b){
  if(name.startsWith('ck-bulk-'))return ckBatch(name,b);
  switch(name){
    case 'ck-notices':return modal('Privacy changes', '<p>Latest 50 changes across profiles in this session. A missing preference could have expired or been cleared. Check the service before assuming your choices changed.</p>'+
      ck.notices.map(e=>'<div><b>'+esc(e.kind)+' · '+esc(e.domain)+'</b><p>'+esc(e.name)+'</p><small>'+esc(e.label)+' · '+stamp(e.at)+'</small></div>').join('')+
      '<button class="btn" data-action="ck-reviewed" data-at="'+ck.notices[0].at+'">Mark displayed changes reviewed</button>');
    case 'ck-reviewed':await call('cookieReviewed',{at:Number(b.dataset.at)});$('#detail').close();break;
    case 'ck-detail':return ckDetail(ck.rows[+b.dataset.i]);
    case 'ck-site':return ckFilter('',ck.rows[+b.dataset.i].meta.domain.replace(/^\./,''));
    case 'ck-next':ckClear();ckPage++;return ckList();
    case 'ck-prev':ckClear();ckPage--;return ckList();
    case 'ck-choice':return ckFilter('Privacy choice');
    case 'ck-watched':return ckFilter('Watching');
    case 'ck-return':return ckFilter('Returning');
    case 'ck-soon':return ckFilter('Expiring soon');
    case 'ck-source':return ckSwitch(b.dataset.store);
    case 'ck-update':toast(await call('cookieRules'));break;
    case 'ck-scan':toast(await call('cookieScan'));break;
    case 'ck-watch-one':{
      await call('cookieWatch',{store:ckSelected.store,key:ckSelected.key,disk:ckSelected.watchStore,paired:ckSelected.row.savedKey});
      $('#detail').close();toast('Watchlist updated.');break;
    }
    case 'ck-saved-fallback':return savedBegin(savedCopy(ckSelected));
    case 'ck-saved-now':return savedConfirm(ckGuide);
    case 'ck-link':case 'ck-remove':case 'ck-family':case 'ck-address':case 'ck-path':case 'ck-back':
    case 'ck-open-live':case 'ck-retry':case 'ck-confirm':case 'ck-allow':case 'ck-disable':
      return ckRemovalAction(name,b);
    case 'ck-help':return modal('Reading cookie evidence',`<h3>After changing your advertising choices</h3>
    <p>Use the same browser profile as Your Online Choices. Review Privacy choice and watch relevant records. Look for Gone, Returned and near-expiry records, then revisit the service to verify your selections. Clearing site data, switching profiles or expiry can reset a saved preference.</p>
    <p>Opting out of personalised advertising does not remove every ad cookie. The monitor cannot read consent decisions or verify which page set every cookie.</p>
    <h3>How privacy impact works</h3>
    <p>High · Recognised advertising identifiers, invasive fingerprinting domain matches or advertising domains with over 90 days remaining.</p>
    <p>Medium · Analytics, advertising service matches, long-lived or cross-site-capable records. Low · Likely site functions or preference records. Unknown · Insufficient evidence.</p>
    <h3>Coverage and privacy</h3><p>Disk checks cover supported local profile locations. Locked files, private browsing, custom locations and brief changes can be missed. Site means cookie domain. Live timestamps are observations. Names and domains appear locally and may contain personal information.</p>
    <p>Raw values are never sent to Watchtower. The recent feed stays in memory. Hashed identities, watch flags and observation times are retained locally for up to 30 days after last observation. Nothing is automatically deleted from your browsers.</p>`);
  }
  await refreshCookies(true);
}
