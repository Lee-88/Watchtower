'use strict';
let paFilter='all',paPage=0,paRows=[],paShown='';
const paNames={20:'FTP data',21:'FTP',22:'SSH / SFTP',23:'Telnet',25:'SMTP',53:'DNS',67:'DHCP',68:'DHCP',80:'HTTP',110:'POP3',123:'NTP',135:'Windows RPC',137:'NetBIOS',139:'NetBIOS',143:'IMAP',161:'SNMP',389:'LDAP',443:'HTTPS',445:'SMB',465:'Secure SMTP',587:'Mail submission',636:'Secure LDAP',853:'DNS over TLS',990:'FTPS',993:'Secure IMAP',995:'Secure POP3',1433:'SQL Server',1900:'UPnP discovery',3306:'MySQL',3389:'Remote Desktop',5353:'Local discovery',5355:'Local names',5432:'PostgreSQL',5900:'VNC',5985:'WinRM',5986:'Secure WinRM',8080:'HTTP alternate',8443:'HTTPS alternate'};
const paName=r=>r.transport==='UDP'&&r.port===443?'QUIC / HTTPS':paNames[r.port]||'Other service';
const paSum=a=>a.reduce((x,y)=>x+y,0);
const paNum=n=>n.toLocaleString();
function preparePulse(){
  paFilter='all';paPage=0;paShown='';paRows=[];
  $('#actions').innerHTML=button('pa-coverage','How detection works','circle-help')+link('ports','Listening ports');
  $('#content').innerHTML=`<div class="pa-dashboard stack"><div id="pa-top"></div>
  <div class="pa-grid"><section class="panel">
    ${panelHead('Service activity','<span id="pa-count" class="counter"></span>','layers')}
    <div class="pa-tools"><input id="pa-search" class="input" type="search" placeholder="Find a service or port" aria-label="Find a service or port" maxlength="50">
    <div class="segment">${[['all','All'],['active','Live'],['arrivals','Hits'],['inbound','In'],['outbound','Out'],['blocks','Blocked']].map(([key,name])=>`<button data-action="pa-filter" data-filter="${key}">${name}</button>`).join('')}</div></div>
    <div id="pa-list"></div><div id="pa-heat"></div></section>
    <div id="pa-side" class="stack"></div></div></div>`;
  $('#pa-search').oninput=()=>{paPage=0;paTable()};
}
function paTable(){
  const p=currentInfo?.pulse;if(!p||!$('#pa-list'))return;
  const q=$('#pa-search').value.toLowerCase().trim();
  const matches=p.services.filter(r=>(paFilter==='all'||r[paFilter])&&[paName(r),r.transport,String(r.port)].some(v=>v.toLowerCase().includes(q)));
  paPage=Math.max(0,Math.min(paPage,Math.ceil(matches.length/8)-1));
  paRows=matches.slice(paPage*8,paPage*8+8);
  all('[data-action=pa-filter]').forEach(b=>b.classList.toggle('selected',b.dataset.filter===paFilter));
  $('#pa-count').textContent=matches.length+' groups';
  const cells=paRows.map((r,i)=>`<button class="pa-service" data-action="pa-row" data-item="${i}">
    <span><b>${paName(r)}</b><small>${r.transport} · ${r.port}</small></span>
    <span class="mint">${paNum(r.active)}</span><span class="blue">${paNum(r.arrivals)}</span><span>${paNum(r.inbound)}</span><span>${paNum(r.outbound)}</span>
    <span class="${r.blocks?'gold':'muted'}">${paNum(r.blocks)}</span>
    <span class="pa-trend">${spark(r.trend,r.blocks?'#f3bb65':'#61aaff','pa'+i)}</span>${icon('chevron-right')}</button>`).join('');
  $('#pa-list').innerHTML=(cells?`<div class="pa-service pa-label"><span>Service</span><span>Live</span><span>Hits</span><span>In</span><span>Out</span><span>Blocked</span><span class="pa-trend">15 min</span><span></span></div>${cells}`:
    empty('No matching service activity','Try All or clear the search. Idle listeners appear in Port review.','radar'))+
    `<div class="pagebar"><span>Page ${paPage+1} of ${Math.max(1,Math.ceil(matches.length/8))}</span><div class="row">
    ${paPage?button('pa-prev','Previous','chevron-left'):''}${(paPage+1)*8<matches.length?button('pa-next','Next','chevron-right'):''}</div></div>
    <div class="chartfoot">Hits are arriving packets. In and Out are sampled TCP starts. These can overlap with blocks. Names are port hints.${p.hidden?' Showing the busiest 128 groups.':''}</div>`;
}
function renderPulse(){
  const p=currentInfo?.pulse;if(!p)return;
  const ids=frame.health.find(h=>h.name==="IDS alerts");
  const headers=frame.health.find(h=>h.name==='Inbound headers');
  const feed=frame.health.find(h=>h.name==='Port events'),net=frame.health.find(h=>h.name==='Connections');
  const key=[p.at,ids?.state,headers?.detail,feed?.state,net?.state,currentInfo.companion].join('/');
  if(paShown===key)return;paShown=key;
  const total=p.arrivals.map((n,i)=>n+p.inbound[i]+p.blocks[i]),peak=Math.max(...total,1);
  const bars=total.map((n,i)=>{
    const end=p.at-(29-i)*30000,tip=`${time(end-30000)} – ${time(end)} · In ${p.inbound[i]} · Hits ${p.arrivals[i]} · Blocks ${p.blocks[i]}`;
    return `<span title="${tip}" class="${end<=p.started?'pa-before':''}">${[p.inbound,p.arrivals,p.blocks].map((a,j)=>`<i style="height:${a[i]*100/peak}%;background:${['#4ee1b1','#61aaff','#f3bb65'][j]}"></i>`).join('')}</span>`;
  }).join('');
  const stat=(name,n,color,ico)=>`<div><small>${icon(ico)}${name}</small><b class="${color}">${paNum(n)}</b></div>`;
  $('#pa-top').innerHTML=`<section class="panel pa-summary"><div class="pa-stats">
    ${stat('Inbound hits',paSum(p.arrivals),'blue','radar')}${stat('TCP starts in',paSum(p.inbound),'mint','arrow-down-left')}
    ${stat('Live TCP',p.active,'mint','activity')}${stat('Blocked reports',paSum(p.blocks),'gold','shield')}
    ${stat('Patterns',p.signals.length,p.signals.length?'rose':'muted','radar')}</div>
    <div class="pa-bars">${bars}</div>
    <div class="pa-axis"><span>15 min ago</span><span>10 min</span><span>5 min</span><span>Now</span></div>
    <div class="chartfoot">${legend(['TCP in','Hits','Blocks'],['#4ee1b1','#61aaff','#f3bb65'])}<span class="end">Overlapping reports · 30s bars since ${time(p.started)}</span></div></section>`;
  const note=feed?.state!=='ok'?'Windows Security feed unavailable or starting. Blocks and failed sign-ins may be missing.':p.lastBlock?'Latest inbound block at '+time(p.lastBlock)+'. Windows may omit other attempts.':'No inbound blocks observed yet. Windows auditing may be off.';
  $('#pa-side').innerHTML=`<section class="panel">${panelHead('Patterns to review',badge(p.signals.length?'high':'unknown',p.signals.length?'Review':'Watching'),'radar')}
    <div class="pa-signals">${p.signals.map((s,i)=>`<button class="feeditem" data-action="pa-signal" data-item="${i}"><span class="rose">${icon('triangle-alert')}</span><div><b>${esc(s.title)}</b><small>${esc(s.peer)} · ${time(s.at)}</small></div>${icon('chevron-right')}</button>`).join('')||
    empty('No patterns flagged','Watching for port sweeps, repeated blocks and failed sign-ins.','scan')}</div>
    <div class="chartfoot">Failed remote sign-ins <b>${p.failures}</b>${link('remote','Remote access')}</div></section>
    <section class="panel">${panelHead('Inbound sources',badge('blue','15 min'),'waypoints')}
    <div class="pa-peers">${p.sources.map((r,i)=>`<button class="feeditem" data-action="pa-peer" data-item="${i}">
      <div><b class="mono">${esc(r.peer)}</b><small>${r.packets} ${r.packets===1?"hit":"hits"} · ${r.blocks} ${r.blocks===1?"block":"blocks"} · ${r.connections} connected</small></div>
      <span class="pill ${r.distinct>=6?'gold':'blue'}">${r.distinct} ${r.distinct===1?"port":"ports"}</span></button>`).join('')||'<p class="inset">No incoming sources observed yet.</p>'}</div></section>
    <section class="panel">${panelHead('Visibility',badge(net?.state==='ok'?'ok':'limited',net?.state==='ok'?'TCP live':'Partial'),'eye')}
    <div class="inset pa-visibility"><p>${esc(note)}</p><p class="${headers?.state==='ok'?'mint':'gold'}">${esc(headers?.detail||"Checking incoming traffic…")}</p><p>${esc(ids?.detail||"Signature feed not connected.")}</p><p>Local tool names and outgoing sweeps do not trigger scan alerts.</p>
    ${p.dropped?`<p class="gold">${paNum(p.dropped)} observations or checks omitted since launch.</p>`:''}
    ${currentInfo.companion?'<p>Companion mode · this view runs independently of the older alert journal.</p>':''}
    ${button('pa-coverage','Check coverage','info')}</div></section>`;
  const hot=p.services.map((r,i)=>({r,i,n:r.arrivals+r.inbound+r.blocks})).filter(x=>x.n).sort((a,b)=>b.n-a.n).slice(0,12);
  $('#pa-heat').innerHTML=panelHead('Busiest inbound ports','<small>Reports · 15 min</small>','chart-column')+
    (hot.length?`<div class="pa-hot inset">${hot.map(({r,i,n})=>`<button data-action="pa-heat" data-item="${i}" style="--level:${Math.round(6+24*n/hot[0].n)}%"><b>${r.transport} ${r.port}</b><span>${paNum(n)}</span></button>`).join('')}</div>`:'<p class="inset">No incoming ports observed yet. Outgoing connections are excluded.</p>');
  paTable();
}
function pulseAction(name,b){
  const p=currentInfo?.pulse;
  if(name==='pa-coverage')return modal('How port detection works',`<div class="hw-steps">
    <h3>What reached this PC?</h3><p>Hits count selected incoming packets addressed to local interfaces. Npcap watches TCP starts and certain unusual flag combinations, plus UDP to ports below 49152. Retries and normal UDP replies can count. In and Out use sampled TCP connections. Live includes already open TCP connections. Direction and service labels are estimates.</p>
    <h3>Did anyone get in?</h3><p>Windows 5152 and 5157 show blocks. Connected means a new established inbound TCP session was seen. Successful sign-ins use 4624, failed ones use 4625. These reports can overlap or be missing. A connection alone does not prove login, exploitation or identity.</p>
    <h3>When do I get a warning?</h3><p>Six local ports from one address in a minute or twelve in 15 minutes. Also 20 blocks on access services in a minute or five failed sign-ins in two minutes. A successful network sign-in within five minutes after a sweep raises a critical flag. Routine discovery, shared addresses and administrative work can trigger these patterns.</p>
    <h3>Incoming threats only</h3><p>No scan alerts based on local tool names or outgoing sweeps. Inbound patterns cannot identify a specific remote program. No packet contents are logged. Watchtower does not inspect payloads or block traffic. An optional external Suricata feed can supply signature alerts. See the Port activity guide.</p>
    <h3>Optional Windows coverage</h3><p>In Advanced Audit Policy → Object Access, check failure auditing for Filtering Platform Connection and Filtering Platform Packet Drop. Packet drops can generate many events. Watchtower leaves your policy unchanged. Fast scans, slow probes, successful exploits and activity elsewhere on the network can escape detection.</p></div>${link('health','Sensor health')}`);
  if(name==='pa-filter'){paFilter=b.dataset.filter;paPage=0;return paTable()}
  if(name==='pa-prev'||name==='pa-next'){paPage+=name==='pa-next'?1:-1;return paTable()}
  if(name==='pa-row'){
    const r=paRows[+b.dataset.item];if(!r)return;
    modal(paName(r)+' · '+r.transport+' '+r.port,values({'Live TCP':r.active,'Inbound hits':r.arrivals,'Incoming':r.inbound,'Outgoing':r.outbound,'Unclear':r.unknown,'Block reports':r.blocks,'Last seen':stamp(r.last),'Sample apps':r.apps.join(', ')||'Unavailable','Sample peers':r.peers.join(', ')})+
      '<p>Incoming and blocked reports use the port on this PC. Outgoing and unclear sessions use the other computer’s port. Examples of apps and peers are listed separately. The port label cannot verify the actual protocol or content.</p>'+link('connections','Inspect current connections'));
  }
  if(name==='pa-heat'){
    const r=p.services[+b.dataset.item];
    if(r){$('#pa-search').value=String(r.port);paPage=0;paFilter='all';paTable()}
    return;
  }
  if(name==='pa-peer'){
    const r=p.sources[+b.dataset.item];if(!r)return;
    pendingLookup++;currentModal={ip:r.peer};
    const registration=r.public?'<p>Lookup sends this public IP to its regional registry. The result identifies an address allocation.</p>'+button('lookup','Look up IP registration','globe')+'<div id="rdap"></div>':'<p>Local or special address · no public lookup.</p>';
    modal('Inbound source · '+r.peer,values({'First seen':stamp(r.first),'Most recent':stamp(r.last),'Inbound hits':r.packets,'Block reports':r.blocks,'TCP connected':r.connections,'Failed sign-ins':r.failures,'Successful sign-ins':r.logons,'Local ports':r.ports.join(', ')+(r.distinct>32?' …':'')})+
      '<p>These are separate observations from one address. A connection can be legitimate. Windows can omit sign-ins and blocks. Check the times in Remote access before drawing conclusions.</p><div class="row">'+link('remote','Remote access')+link('ports','Port review')+'</div>'+registration);
  }
  if(name==='pa-signal'){
    const s=p.signals[+b.dataset.item];if(!s)return;
    modal(s.title,values({'Priority':s.severity,'Observed':stamp(s.at),'Peer address':s.peer,'Ports at trigger':s.ports.join(', ')})+
    `<p>${esc(s.detail)}</p><p>Check whether you recognise the device and expected this activity. Review Remote access for successful sign-ins and Port review for exposed services. Blocks can include repeated requests. This signal alone cannot show who ran a tool or whether access succeeded.</p>
    <div class="row">${link('remote','Remote access')}${link('ports','Port review')}</div>`);
  }
}
