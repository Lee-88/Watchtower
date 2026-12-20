'use strict';
let currentInfo=null, appHidden=false,appVersion='',defKey='',portKey='',portData=[],portMode='network',
    cisaOffset=0,cisaRequest=0,cisaPage=null,searchDelay,patchStatus=null;
function prepareDefence(id){
  defKey=portKey='';portData=[];cisaRequest++;clearTimeout(searchDelay);
  if(id==='defence'){
    $('#actions').innerHTML=button('recheck','Check again','refresh-cw');
    $('#content').innerHTML='<div class="notice">Checking this computer…</div>';
  }
  if(id==='ports'){
    portMode='network';
    $('#actions').innerHTML=button('reference','Save comparison','fingerprint');
    $('#content').innerHTML=`<div id="port-stats" class="portstats"></div>
      <section class="panel">
        <div class="controls">
          <div class="search">${icon('search')}<input id="port-search" class="input" type="search" maxlength="110" aria-label="Search ports" placeholder="Search app, port or service"></div>
          <select id="port-type" aria-label="Show ports"><option value="network">Network TCP</option><option value="change">New TCP listeners</option><option value="sensitive">Remote access &amp; sharing</option><option value="local">This PC only</option><option value="udp">UDP bindings</option><option value="all">All endpoints</option></select>
        </div>
        <div id="port-rows" class="tablebox"></div>
        <div id="port-note" class="chartfoot"></div>
      </section><div class="notice">${icon('info')}<span>Windows reports where an app waits for traffic. The firewall, network and router decide what can reach it. Nothing here tests an external connection.</span>${link('defence','Defence centre')}</div>`;
    $('#port-search').oninput=()=>renderPorts(true);
    $('#port-type').onchange=e=>{portMode=e.target.value;renderPorts(true)};
  }
  if(id==='advisories')advisoryShell();
}
function modal(title,body){
  const d=$('#detail');
  d.innerHTML=panelHead(esc(title),`<button class="iconbtn" data-action="close" title="Close">${icon('x')}</button>`)+'<div class="pad stack">'+body+'</div>';
  if(!d.open)d.showModal();
  d.scrollTop=0;
}
function dialogError(message){
  const el=document.createElement('p');el.className='notice caution';el.textContent=message;$('#detail').append(el);el.scrollIntoView();
}
function settingAction(key){
  const label={remote:'Remote Desktop settings',security:'Windows Security settings',firewall:'Windows Security settings',update:'Windows Update',sharing:'Network settings'}[key];
  if(!label||frame?.admin)return '';
  return `<button class="btn" data-action="settings" data-setting="${esc(key)}">${icon('external-link')}${esc(label)}</button>`;
}
const titleState=s=>({ok:'In place',review:'Review',unknown:'Unconfirmed',attention:'Check now'})[s]||'Checking';
const stateIcon=s=>s==='ok'?'circle-check':s==='unknown'?'circle-help':'circle-alert';
const stateColor=s=>({ok:'mint',review:'gold',attention:'rose',unknown:'off'})[s]||'muted';
const checksOrder=['attention','review','unknown','ok'];
const checkIcons={firewall:'shield',rdp:'monitor',assistance:'user-round-check',winrm:'terminal',smb1:'folder',restart:'refresh-cw',antivirus:'shield-check',signatures:'database'};
function assessments(){
  let result=[...(currentInfo.checks||[])];
  if(!result.length)return [];
  for(const [name,id,title] of [['Microsoft Defender','antivirus','Virus protection'],['Defender signatures','signatures','Defender updates']]){
    const h=frame.health.find(x=>x.name===name);
    let state=h?.state==='ok'?'ok':h?.detail?.includes('unavailable')||!h?'unknown':'review';
    let summary=state==='ok'?(id==='antivirus'?'Microsoft Defender reports real-time and tamper protection on.':'Defender reports recent security intelligence.'):
      id==='antivirus'?'Check which antivirus is protecting your PC.':'Check the latest security intelligence in Windows Security.';
    result.push({id,title,state,summary,evidence:h?.detail||'Windows status unavailable.',action:id==='antivirus'?'Check Virus & threat protection for the active provider and any unresolved findings.':'If definitions are old, check Protection updates in Windows Security.',settings:'security'});
  }
  return result.sort((a,b)=>checksOrder.indexOf(a.state)-checksOrder.indexOf(b.state));
}
function checkDetails(id){
  let item=assessments().find(x=>x.id===id);if(!item)return;
  modal(item.title,`<div>${badge(stateColor(item.state),titleState(item.state))}</div><p>${esc(item.summary)}</p>
    <div><h3>What Windows reported</h3><p>${esc(item.evidence)}</p></div>
    <div><h3>What you can do</h3><p>${esc(item.action)}</p></div>
    <div class="row">${settingAction(item.settings)}${item.id==='firewall'||item.id==='smb1'?link('ports','Review ports'):''}</div>`);
}
function renderDefence(){
  const r=currentInfo,items=assessments(),ok=items.filter(x=>x.state==='ok').length;
  const alerts=frame.stats.alerts,changed=r.portChanges;
  const mark=JSON.stringify([items,alerts,changed,r.listeners,r.checkedAt,r.companion,r.catalog,patchStatus,frame.health.map(h=>[h.name,h.state])]);
  if(mark!==defKey){
    defKey=mark;
    const h=frame.health.find(x=>x.name==='Windows Security');
    const count=items.length;
    let headline=!count?'Reading Windows settings':ok===count?'All '+count+' checks in place':(count-ok)+' '+(count-ok===1?'setting to review':'settings to review');
    const guide=r.companion?'Your earlier version records activity and sends alerts. This version takes over when it exits.':
      h?.state!=='ok'?'Windows Security log coverage is limited or unconfirmed. Some sign-ins and file reads may be missing.':'These checks cover local settings. Unfamiliar activity still deserves a closer look.';
    const checks=items.map(c=>`<button class="checkrow" data-action="check-detail" data-check="${esc(c.id)}">
      <span class="centericon">${icon(checkIcons[c.id]||'shield')}</span>
      <div><b>${esc(c.title)}</b><p>${esc(c.summary)}</p></div>${badge(stateColor(c.state),titleState(c.state))}${icon('chevron-right')}</button>`).join('');
    const status=alerts>0?'rose':ok===count&&count?'mint':'gold';
    const info=(label,body,ico,dest,tone)=>`<button class="quickrow" data-go="${dest}"><span class="centericon ${tone}">${icon(ico)}</span><div><b>${esc(label)}</b><p>${esc(body)}</p></div>${icon('chevron-right')}</button>`;
    const summary=r.catalog?.count?`${r.catalog.count.toLocaleString()} entries · ${r.catalog.state!=='ok'?'Refresh recommended':r.catalog.newCount?r.catalog.newCount+' new in latest update':'Saved locally'}`:'Review published security notices on demand.';
    $('#content').innerHTML=`<div class="safety-summary panel">
      <div class="signal-mark ${status}">${icon(alerts?'shield-alert':status==='mint'?'shield-check':'shield')}</div>
      <div class="safety-title"><span class="eyebrow">LOCAL SECURITY REVIEW</span><h2>${esc(headline)}</h2><p>${esc(guide)}</p></div>
      <div class="statgroup"><button data-go="alerts"><b class="${alerts?'rose':'mint'}">${alerts}</b>Open alerts</button><button data-go="ports"><b class="${changed?'gold':'white'}">${changed}</b>New listeners</button></div>
    </div>
    <div class="split security-split">
      <section class="panel">${panelHead('Protection checks',`<small>${r.checkedAt?'Checked '+time(r.checkedAt):'Checking…'}</small>`,'shield-check')}
        ${checks||empty('Contacting Windows','Usually ready in a few seconds.','clock')}
        <div class="chartfoot">${icon('info')}Select a setting for evidence and next steps. ${link('health','View coverage')}</div>
      </section>
      <div class="stack">
        <section class="panel">${panelHead('Review and update','','sliders-horizontal')}
        ${info('Ports and sharing',`${r.listeners} TCP listeners · Review scope and firewall rules.`,'ethernet-port','ports','blue')}
        ${info('Security advisories',summary,'book-open','advisories','purple')}
        <button class="quickrow" data-action="updates"><span class="centericon gold">${icon('cloud-download')}</span><div><b>Pending Windows updates</b><p>${patchStatus?esc(patchStatus.detail.split('. ')[0]):'Read Windows’ saved update list without going online.'}</p></div>${icon('chevron-right')}</button>
        </section>
        <section class="panel">${panelHead('Live on this PC',link('overview','Overview'),'activity')}<div id="mini-traffic"></div><div class="chartfoot" id="resources"></div></section>
        <section class="panel">${panelHead('How to read this page','','info')}
          <div class="inset"><p>These checks cover Windows settings. A new listener can come from a normal app update. Check the owner and time before making changes.</p></div>
        </section>
      </div>
    </div>`;
  }
  const s=frame.sample;
  $('#mini-traffic').innerHTML=['rx','tx'].map((field,i)=>`<div><p>${i?'Upload':'Download'}</p><b style="color:${palette[i]}">${bytes(s[field]/s.seconds,true)}</b>${spark(liveStream.map(x=>x[field]/x.seconds),palette[i],'live'+i)}</div>`).join('');
  $('#resources').innerHTML=usageText();
}
function usageText(){
  const u=currentInfo?.usage;
  return !u?'Measuring this version…':`<span title="This release and its visible WebView2 helper processes. CPU is averaged across all logical processors. Memory is private committed memory.">This version</span><span>CPU <b>${u.cpu==null?'…':u.cpu+'%'}</b></span><span>Private <b>${bytes(u.memory)}</b></span>`;
}
function localOnly(r){
  const ip=r.localIp.toLowerCase().replace(/^::ffff:/,'');
  return ip.startsWith('127.')||ip==='::1';
}
function portScope(r){
  if(localOnly(r))return 'This PC only';
  if(r.localIp==='::'||r.localIp==='0.0.0.0')return 'All interfaces';
  return 'One interface';
}
function service(r){
  const name=({22:'Secure shell',23:'Telnet',53:'DNS',80:'Web service',135:'Windows RPC',137:'NetBIOS name',138:'NetBIOS datagram',139:'Windows sharing',443:'Secure web',445:'File sharing',1900:'Device discovery',2375:'Container management',3389:'Remote Desktop',5353:'Local discovery',5355:'Name resolution',5985:'Remote management',5986:'Remote management',9222:'Developer tools'})[r.localPort];
  return name||(r.localPort>=5900&&r.localPort<=5909?'Screen sharing':'');
}
function sensitive(r){
  return !localOnly(r)&&r.protocol==='TCP'&&([22,23,135,139,445,2375,3389,5985,5986,9222].includes(r.localPort)||(r.localPort>=5900&&r.localPort<=5909));
}
function renderPorts(force=false){
  if(!currentInfo?.ports||!$('#port-rows'))return;
  const {ports,policy}=currentInfo,input=$('#port-search').value.trim().toLowerCase();
  const key=JSON.stringify([ports,policy,input,portMode]);
  if(!force&&key===portKey)return;portKey=key;
  const changes=new Set(ports.changes);
  const stats=[['network','Network TCP','ethernet-port','blue'],['local','This PC only','monitor','mint'],['udp','UDP bindings','layers','purple'],['change','New listeners','fingerprint','gold']];
  const allPorts=ports.rows.map((r,i)=>({...r,changed:changes.has(i)}));
  const fits=(r,m)=>m==='change'?r.changed:m==='local'?r.protocol==='TCP'&&localOnly(r):m==='sensitive'?sensitive(r):m==='network'?r.protocol==='TCP'&&!localOnly(r):m==='udp'?r.protocol==='UDP':true;
  $('#port-stats').innerHTML=stats.map(([m,label,ico,color])=>`<button data-action="scope" data-scope="${m}" class="panel ${m===portMode?'chosen':''}"><span class="centericon ${color}">${icon(ico)}</span><span>${label}</span><b>${allPorts.filter(r=>fits(r,m)).length}</b></button>`).join('');
  const relevant=r=>policy?.rules.filter(rule=>rule.protocol===r.protocol&&rule.port===r.localPort)||[];
  portData=allPorts.filter(r=>fits(r,portMode)&&(!input||[r.protocol,r.process,r.pid,r.localIp,r.localPort,service(r),portScope(r)].join(' ').toLowerCase().includes(input)))
    .sort((a,b)=>Number(b.changed)-Number(a.changed)||Number(sensitive(b))-Number(sensitive(a))||a.localPort-b.localPort);
  const table=$('#port-rows'),scroll=table.scrollTop;
  table.innerHTML=portData.length?`<table>${ths(['Port','App','Common use','Listening scope','Port rules','Comparison'])}<tbody>${portData.map((r,i)=>{
    let matches=relevant(r);
    let change=r.protocol!=='TCP'||localOnly(r)?'—':r.changed?badge('gold','New'):ports.available?'No change flagged':'Incomplete';
    return `<tr data-port="${i}" data-action="port-detail" tabindex="0">
      <td class="mono">${r.protocol} ${r.localPort}</td><td>${proc(r)}</td><td>${esc(service(r)||'App-specific')}</td>
      <td>${badge(localOnly(r)?'mint':r.localIp==='::'||r.localIp==='0.0.0.0'?'blue':'off',portScope(r))}</td>
      <td>${localOnly(r)?'—':matches.length?matches.length+' matched':policy?.state!=='ok'?'Unconfirmed':'None listed'}</td><td>${change}</td></tr>`;
  }).join('')}</tbody></table>`:empty(!ports.available?'Connection data incomplete':portMode==='change'?'No new listeners flagged':'No matching endpoints','Try a different filter or search.','search');
  table.scrollTop=scroll;
  $('#port-note').textContent=ports.problem||(!ports.available?'Comparison paused while a socket reading is incomplete.':`${portData.length} endpoints · TCP comparison against ${ports.savedAt?stamp(ports.savedAt):'the first complete reading this session'} · Changes appear after two readings.`);
}
function portDetails(index){
  const r=portData[index],policy=currentInfo.policy;if(!r)return;
  const local=localOnly(r),udp=r.protocol==='UDP',sharing=[139,445].includes(r.localPort);
  const rules=policy?.rules.filter(x=>x.port===r.localPort&&x.protocol===r.protocol)||[];
  const meaning=local?'This address is used for communication inside this computer.':udp?'UDP apps bind a port to send or receive messages. This alone does not show who sent anything.':'An app is waiting for TCP connections. This entry does not show a successful connection or a sign-in.';
  const advice=local?'No firewall change is suggested for a loopback address.':sharing?'If you do not share files or printers, review Advanced sharing settings. Keep sharing off on public networks when it is unnecessary.':
    r.localPort===135?'Windows uses this port for everyday system services. Check your firewall profile before changing a service.':
    'Check the owning app and whether you use this feature. Review incoming firewall exceptions before changing settings.';
  modal(r.protocol+' port '+r.localPort,`<p>${esc(meaning)}</p>${values({'App':r.process,'Process ID':r.pid,'Location':r.path||'Unavailable','Local address':r.localIp,'Scope':portScope(r),'Common use':service(r)||'App-specific','Observed since':stamp(r.since)})}
    <p>Port numbers suggest a common use. The actual app may use them differently.</p>
    ${local?'':`<div><h3>Inbound rules naming this port</h3>
    <p>${esc(policy?.detail)}</p>${rules.slice(0,40).map(x=>`<div class="rule"><b>${esc(x.name)}</b><p>${esc(x.action)} · ${esc(x.scope)}</p></div>`).join('')||'<p>No explicit rule listed here. Broader rules and other conditions can still apply.</p>'}
    ${rules.length>40?'<p>Showing 40 matching rules.</p>':''}</div>`}
    <div><h3>Suggested next step</h3><p>${esc(advice)}</p></div>
    <div class="row">${!local?settingAction(sharing?'sharing':'firewall'):''}<button class="btn" data-go="connections" data-filter="${esc(r.process)}">App connections</button></div>`);
}
function advisoryShell(){
  cisaOffset=0;cisaPage=null;
  $('#actions').innerHTML=button('kev','Refresh catalog','cloud-download','primary');
  $('#content').innerHTML=`<div class="notice">${icon('info')}<span>The CISA catalog lists issues exploited in the wild. Search stays on this PC. No list of your programs, ports or activity is uploaded.</span></div>
    <div class="split advisory-layout">
      <section class="panel">
        ${panelHead('CISA advisory catalog','<small id="catalog-count"></small>','book-open')}
        <div class="controls"><div class="search">${icon('search')}<input class="input" id="advisory-search" type="search" maxlength="120" placeholder="Search a product, publisher or CVE" aria-label="Search saved advisories"></div>
        <select id="advisory-filter" aria-label="Catalog category"><option value="all">All products</option><option value="new">New in latest update</option><option value="windows">Windows</option><option value="browser">Browsers</option><option value="network">Network devices &amp; VPNs</option></select></div>
        <div class="tablebox" id="advisory-rows"></div><div class="pagebar" id="advisory-page"></div>
      </section>
      <div class="stack">
        <section class="panel">${panelHead('Check a CVE with NIST','','search')}
          <div class="inset stack"><p>A CVE is a public reference number for a software security issue. Send one ID to NIST to see its status and severity.</p>
            <div class="row cve-search"><input id="cve" class="input mono" placeholder="CVE-YYYY-NNNN" aria-label="CVE reference" maxlength="28" spellcheck="false">${button('nvd','Look up','search')}</div>
            <div id="nvd-result" hidden></div>
            <small>This product uses the NVD API but is not endorsed or certified by the NVD.</small>
          </div>
        </section>
        <section class="panel">${panelHead('How to prioritise','','list-filter')}
          <div class="inset stack"><p><b>1. Check the product.</b> Compare the product and version with the publisher’s affected versions. A shared name alone is insufficient.</p>
          <p><b>2. Prioritise verified matches.</b> Use the publisher’s update tool, Windows Update or your router manufacturer’s support site.</p>
          <p><b>3. Plan the restart.</b> Save your work, install the fix when convenient and confirm the version changed.</p>
          <div class="row">${button('updates','Read update cache','history')}${settingAction('update')}</div></div>
        </section>
        <section class="panel">${panelHead('Source and freshness','','database')}<div class="inset"><p id="catalog-date"></p><p>Category filters use product names and may miss related products. Use All products for the full saved catalog.</p></div></section>
      </div>
    </div>`;
  $('#advisory-search').oninput=()=>{clearTimeout(searchDelay);searchDelay=setTimeout(()=>loadCatalog(0),250)};
  $('#advisory-filter').onchange=()=>loadCatalog(0);
  $('#cve').onkeydown=e=>{if(e.key==='Enter')$('[data-action="nvd"]').click()};
  loadCatalog(0);
}
async function loadCatalog(offset){
  if(view!=='advisories')return;
  const request=++cisaRequest;
  try{
    const data=await call('catalog',{search:$('#advisory-search').value,category:$('#advisory-filter').value,offset});
    if(request!==cisaRequest||view!=='advisories')return;
    cisaPage=data;cisaOffset=offset;
    const {rows:entries,status,matches}=data;
    $('#catalog-count').textContent=status.count?matches.toLocaleString()+' matching':'No local copy';
    $('#catalog-date').textContent=status.detail+(status.downloaded?' Saved '+stamp(status.downloaded)+'. The first download sets the comparison.':'');
    $('#advisory-filter option[value=new]').textContent='New in latest update'+(status.count?' ('+status.newCount+')':'');
    $('#catalog-date').className=status.state==='limited'||status.state==='error'?'gold':'';
    let el=$('#advisory-rows');
    el.innerHTML=entries.length?`<table>${ths(['Date added','Product','Reference','Possible impact'])}<tbody>${entries.map((a,i)=>`<tr tabindex="0" data-advisory="${i}" data-action="advisory-detail"><td class="mono">${esc(a.added)}</td><td title="${esc(a.vendor+' · '+a.product)}"><b>${esc(a.product)}</b><br><small>${esc(a.vendor)}</small></td><td class="mono blue">${esc(a.id)}</td><td>${esc(a.title)}</td></tr>`).join('')}</tbody></table>`:
      status.count?empty('No matches in the saved catalog','Check another product name or search all categories.','search'):
      `<div class="empty empty-feed">${icon('book-open')}<b>Build your reading list</b><p>Use Refresh catalog to download the latest public advisories from CISA. You choose when to refresh. No updates are installed.</p>${button('kev','Get public catalog','download')}</div>`;
    el.scrollTop=0;
    $('#advisory-page').innerHTML=status.count?`<span>${matches?offset+1:0}–${offset+entries.length} of ${matches.toLocaleString()} · ${status.state==='ok'?'Stored locally':'Check freshness'}</span>
      <div class="row"><button class="btn" data-action="catalog-prev" ${offset===0?'disabled':''}>Newer</button><button class="btn" data-action="catalog-next" ${offset+50>=matches?'disabled':''}>Older</button></div>`:'<span>Source · U.S. Cybersecurity and Infrastructure Security Agency</span>';
  }catch(e){toast(e.message,true)}
}
function advisoryDetails(i){
  const a=cisaPage?.rows[i];if(!a)return;
  modal(a.id,`<h3>${esc(a.vendor)} · ${esc(a.product)}</h3><p>${esc(a.title)} · Added to CISA on ${esc(a.added)}.</p>
    <div><h3>Next step</h3><p>${esc(a.action)}</p><p>Verify affected versions with the publisher. This advisory was not matched against your PC.</p></div>
    <div><p>Only the selected CVE number goes to NIST when you choose Look up.</p><div style="margin-top:10px">${button('nvd-row','Look up with NIST','search').replace('data-action=',`data-cve="${esc(a.id)}" data-action=`)}</div><p id="nvd-modal"></p></div>`);
}
async function defenceAction(name,b){
  switch(name){
    case 'handover':modal('One recorder, shared history',`<p>An earlier copy records the journal and handles optional sensors. This release monitors cookies, hardware and port activity independently. While it is a companion, those findings appear in Hardware health and Port activity without adding alerts to the shared journal.</p>
      <p>Keep both open as long as you like. After the earlier app closes, this version automatically takes over. A brief gap is possible. The next start at sign-in uses the version you explicitly selected in Controls.</p>${link('health','Check recording status')}`);break;
    case 'recheck':toast(await call('recheck'));setTimeout(()=>refresh(true),900);break;
    case 'check-detail':checkDetails(b.dataset.check);break;
    case 'settings':await call('settings',{key:b.dataset.setting});break;
    case 'scope':portMode=b.dataset.scope;$('#port-type').value=portMode;renderPorts(true);break;
    case 'port-detail':portDetails(+b.dataset.port);break;
    case 'reference':toast(await call('reference'));refresh(true);break;
    case 'updates':{
      modal('Windows Update cache','<p id="reading-updates">Reading the last results stored by Windows. This can take a moment…</p>');
      patchStatus=await call('updates');
      if(!$('#reading-updates'))return;
      modal('Windows Update cache',`<div>${badge(stateColor(patchStatus.state),patchStatus.state==='ok'?'No pending items listed':titleState(patchStatus.state))}</div>
        <p>${esc(patchStatus.detail)}</p><p>Reading the cache does not contact Microsoft or install updates. Windows Update can check for newer information.</p>
        ${patchStatus.titles.map(t=>`<div class="rule">${esc(t)}</div>`).join('')}<div class="row">${settingAction('update')}</div>`);
      if(view==='defence')renderDefence();break;
    }
    case 'kev':{
      const original=b.innerHTML;b.textContent='Checking…';
      try{toast(await call('kev'));await loadCatalog(0)}finally{b.innerHTML=original}break;
    }
    case 'catalog-prev':await loadCatalog(Math.max(0,cisaOffset-50));break;
    case 'catalog-next':await loadCatalog(cisaOffset+50);break;
    case 'advisory-detail':advisoryDetails(+b.dataset.advisory);break;
    case 'nvd-row':case 'nvd':{
      const cve=(b.dataset.cve||$('#cve').value).trim().toUpperCase(),el=$(name==='nvd'?'#nvd-result':'#nvd-modal');
      el.hidden=false;
      if(!/^CVE-[0-9]{4}-[0-9]{4,19}$/.test(cve)){el.textContent='Use CVE, a four-digit year and a number with at least four digits, separated by dashes.';break}
      el.textContent='Checking NIST for '+cve+'…';
      try{el.textContent=await call('nvd',{cve})}catch(e){el.textContent=e.message}
      break;
    }
  }
}
