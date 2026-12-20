'use strict';
const $ = s=>document.querySelector(s), all=s=>[...document.querySelectorAll(s)];
const esc = a=>String(a??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const icon=(name)=>`<svg class="ico" viewBox="0 0 24 24" aria-hidden="true">${icons[name]||icons.activity}</svg>`;
const button=(act,label,ico,extra='')=>`<button class="btn ${extra}" data-action="${act}">${ico?icon(ico):''}${label}</button>`;
const link=(view,label)=>`<button class="link" data-go="${view}">${label}${icon('chevron-right')}</button>`;
const badge=(state,label)=>`<span class="pill ${state==='notice'?'noticelevel':esc(state)}"><i class="dot"></i>${esc(label||cap(state))}</span>`;
const empty=(title,hint,ico='inbox')=>`<div class="empty">${icon(ico)}<b>${esc(title)}</b><p>${esc(hint)}</p></div>`;
const cap=s=>s.charAt(0).toUpperCase()+s.slice(1);
const pad=n=>String(n).padStart(2,'0');
const time=t=>{let d=new Date(t);return [d.getHours(),d.getMinutes(),d.getSeconds()].map(pad).join(':')};
const stamp=t=>new Date(t).toLocaleDateString(undefined,{day:'2-digit',month:'short'})+' '+time(t);
const dateInput=t=>{const d=new Date(t);return `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}T${time(t).slice(0,5)}`};
function quantity(n){
  if(n==null)return ['—',''];
  let u=0;while(n>=1024&&u<4){u++;n/=1024}
  return [n.toFixed(!u||n>=100?0:n>=10?1:2),['B','KiB','MiB','GiB','TiB'][u]]
}
const bytes=(n,rate=false)=>n==null?'—':quantity(n).join(' ')+(rate?'/s':'');
const duration=n=>n<59.5?Math.round(Math.max(0,n))+'s':n<3600?Math.floor(Math.round(n)/60)+'m '+Math.round(n)%60+'s':Math.floor(n/3600)+'h '+Math.floor((n%3600)/60)+'m';
const endpoint=(ip,port)=>ip?(ip.includes(':')?'['+ip+']':ip)+':'+port:'—';
const palette=['#4ee1b1','#61aaff','#b29afa','#f0b965','#5e798f'];
const titles={
  overview:['Monitor','Overview','layout-dashboard','Security overview',''],
  defence:['Monitor','Defence centre','shield-check','Defence centre','What Windows allows on this computer and what you can do next.'],
  hardware:['Monitor','Hardware health','hard-drive','Hardware health','Windows reports on drives, hardware faults and unexpected shutdowns. No drive scans or test writes.'],
  cookies:['Monitor','Cookie monitor','fingerprint','Cookie monitor','Browser profiles, privacy impact and returning trackers · local observations only'],
  pulse:['Monitor','Port activity','radar','Port activity','Incoming activity on this PC · last 15 minutes'],
  ports:['Monitor','Port review','ethernet-port','Port review','See which apps are waiting for connections and what changed. Select a row for a plain-language explanation.'],
  advisories:['Monitor','Advisories','book-open','Security advisories','Check public guidance and plan updates. An advisory does not mean this computer is affected.'],
  connections:['Monitor','Connections','waypoints','Connections','Live TCP peers, listening ports and bound UDP sockets. Select a row to inspect the owner.'],
  traffic:['Monitor','Traffic history','chart-area','Traffic history','Compare interface traffic, browser transfers and active keyboard seconds on the same timeline.'],
  packets:['Monitor','Packet counts','boxes','Packet counts','Interface packet totals per interval, including unicast and non-unicast traffic. Select an interval to see matching transfers.'],
  transfers:['Monitor','Transfer catalog','layers','Transfer catalog','TCP and UDP send and receive events grouped by process, direction and endpoint every two seconds.'],
  alerts:['Investigate','Alerts','shield-alert','Alerts','High and critical observations. Open an alert to review the evidence and next steps.'],
  remote:['Investigate','Remote access','monitor-dot','Remote access','Remote sessions, sign-ins, share checks and connections that warrant review.'],
  files:['Investigate','File activity','folder-open','File activity','Folder notifications show changes. Windows auditing can also identify access by a user or process.'],
  journal:['Investigate','Event journal','scroll-text','Event journal','Search the local timeline by application, event ID, file path or address.'],
  devices:['System','Network devices','network','Network devices','Active adapters and the Windows neighbor cache. Entries may be stale and do not cover every device on your network.'],
  health:['System','Sensor health','activity','Sensor health','Current coverage and gaps for this Windows session. Limited visibility affects what the monitor can detect.'],
  controls:['System','Controls','sliders-horizontal','Monitoring controls','Preferences are local to this Windows account. Changes apply when saved.']
};
const periods=[[300,'5 min'],[3600,'1 hour'],[86400,'24 hours'],[604800,'7 days'],[2592000,'30 days']];
let seq=0,waiting=new Map(),view='overview',frame=null,series=[],entries=[],query={},seconds=300,until=0,
    generation=0,reading=false,paused=false,prefs=null,rows=[],isMain=true,toastTimer,searchTimer,plotDefs=[],pendingLookup=0,liveStream=[],currentModal;
window.failures=[];
function reportError(message){if(failures.length===12)failures.shift();failures.push(message);toast(message,true)}
window.addEventListener('error',e=>reportError(e.message));
window.addEventListener('unhandledrejection',e=>reportError(e.reason?.message||String(e.reason)));
chrome.webview.addEventListener('message',e=>{
  if(typeof e.data.hidden==='boolean'){appHidden=e.data.hidden;if(!appHidden&&!paused)refresh();return}
  if(e.data.navigate){navigate(e.data.navigate);return}
  const {id,error,data}=e.data,r=waiting.get(id);
  if(!r)return;
  waiting.delete(id);clearTimeout(r.timeout);if(error)r.reject(new Error(error));else r.resolve(data);
});
function call(cmd,data={}){
  const id=++seq;
  return new Promise((resolve,reject)=>{
    const timeout=setTimeout(()=>{waiting.delete(id);reject(new Error('No response from the monitor. Check sensor health.'))},cmd==='read'?18000:360000);
    waiting.set(id,{resolve,reject,timeout});chrome.webview.postMessage({id,cmd,data});
  });
}
function toast(text,bad=false){clearTimeout(toastTimer);let el=$('#toast');el.hidden=false;el.textContent=String(text);el.className=bad?'bad':'';toastTimer=setTimeout(()=>el.hidden=true,bad?9000:4000)}
function buildNav(){
  let section='',s='';
  for(const [id,[group,label,ico]] of Object.entries(titles)){
    if(group!==section){s+=`<div class="label">${group}</div>`;section=group}
    s+=`<button data-go="${id}">${icon(ico)}${label}${id==='alerts'?'<span class="badge">0</span>':''}</button>`;
  }
  $('#menu').innerHTML=s;
  for(const [id,name] of Object.entries({'menu-btn':'panel-left',pin:'pin',pause:'pause',tray:'minimize-2',layout:'columns-3',pop:'panels-top-left'}))$('#'+id).innerHTML=icon(name)+(id==='pop'?'Pop out':'');
}
function rangeTabs(){
  return `<div class="segment">${periods.map(([n,t])=>`<button data-period="${n}" class="${seconds===n?'selected':''}">${t}</button>`).join('')}</div>`;
}
function status(){
  if(!frame)return;
  let f=frame,ok=f.health.filter(h=>h.state==='ok').length,limited=f.health.filter(h=>['limited','error'].includes(h.state)).length;
  let badgeEl=$('nav .badge');badgeEl.textContent=f.stats.alerts;badgeEl.classList.toggle('hot',f.stats.alerts>0);
  $('#device').innerHTML=icon('monitor')+`<div><b title="${esc(f.host)}">${esc(f.host)}</b><small>${f.admin?'Administrator':'Standard session'}</small></div>`;
  const info=f.health.filter(h=>h.state==='info').length;
  $('#coverage').innerHTML=`<div><b>Sensor coverage</b><span class="mono mint">${ok}/${f.health.length}</span></div><div class="railbar"><div style="width:${100*ok/f.health.length}%"></div></div><small>${limited?`<span class="gold">${limited} limited</span> · `:''}${info?info+' info · ':''}${f.health.length-ok-limited-info} off</small>`;
  let w=$('#warning');
  const bad=f.health.find(h=>h.state==='error');
  $('nav [data-go="cookies"]').classList.toggle('ck-hot',!!currentInfo?.cookieNotice);
  const pulseCount=currentInfo?.pulseCount||0;
  $('nav [data-go="pulse"]').classList.toggle('hw-hot',!!pulseCount);
  const hardware=view!=='hardware' && currentInfo?.hardwareWarning;
  $('nav [data-go="hardware"]').classList.toggle('hw-hot',!!currentInfo?.hardwareWarning);
  w.hidden=!(bad||f.stats.critical||paused||hardware);
  if(!w.hidden){
    let dest=paused?'pause':bad?'health':f.stats.critical?'alerts':'hardware';
    w.dataset.to=dest;w.innerHTML=icon(paused?'pause':'triangle-alert')+esc(paused?'Display paused. Background monitoring continues.':bad?bad.name+' · '+bad.detail:`${f.stats.critical} unreviewed critical alert(s). Inspect the Windows evidence.`)+`<span class="link end">${paused?'Resume':bad?'Check sensors':'Review'} ${icon('chevron-right')}</span>`;
  }
  if(!paused&&!bad&&!f.stats.critical&&hardware)w.innerHTML=icon('triangle-alert')+esc(hardware)+`<span class="link end">Hardware health ${icon('chevron-right')}</span>`;
  if(w.hidden&&pulseCount&&view!=='pulse'){
    w.hidden=false;w.dataset.to='pulse';w.innerHTML=icon('radar')+pulseCount+' port activity pattern(s) in the last 15 minutes. <span class="link end">Review port activity</span>';
  }
  tick();
}
function tick(){
  $('#clock').textContent=time(Date.now());
  const age=frame?Date.now()-frame.at:0;
  let text=paused?'Paused':!frame?'Starting':age>15500?'Delayed':'Live';
  $('#status').textContent=text;
  $('#status').className='live'+(text!=='Live'?' warn':'');
  if(!paused&&frame&&age>15500){let w=$('#warning');w.hidden=false;w.dataset.to='health';w.textContent='Sampling delayed. Last observation at '+stamp(frame.at)+'. Check sensor health.'}
}
function navigate(id,filter='',restore=null){
  if(!Object.hasOwn(titles,id))return;
  if(navStarted && !restore && !(view===id&&id==='controls'))navRemember();
  if(view==='cookies')ckClear();
  navStarted=true;navScroll=null;
  clearTimeout(searchTimer);generation++;view=id;
  call('view',{view}).catch(e=>toast(e.message,true));
  if(innerWidth<=1040)document.body.classList.add('collapsed');
  $('#detail').close();$('#tip').hidden=true;
  all('nav button').forEach(b=>b.classList.toggle('active',b.dataset.go===view));
  const [group,label,ico,title,desc]=titles[view];
  $('#section').textContent=group;$('#crumb').innerHTML=icon('chevron-right')+label;
  $('h1').textContent=title;$('#desc').textContent=desc;
  seconds=id==='traffic'?3600:300;until=0;
  query={view,text:filter,level:'',start:0,end:0,offset:0};
  if(view==='connections')query.level='active';
  if(restore){query={...restore.query};seconds=restore.seconds;until=restore.until}
  const history=['journal','files','remote','transfers','alerts'].includes(view);
  $('#actions').innerHTML=['traffic','packets','overview'].includes(view)?rangeTabs():view==='controls'?button('save','Save preferences','check','primary'):history?button('export','Export page','download'):'';
  if(['remote','files','health'].includes(view))$('#actions').insertAdjacentHTML('afterbegin',button('audit-details','Check coverage','activity'));
  $('main').scrollTop=0;plotDefs=[];prefs=null;entries=[];series=[];rows=[];
  $('#content').classList.toggle('overview',view==='overview');
  $('#content').innerHTML=history||view==='connections'?tableShell():['traffic','packets'].includes(view)?historyShell():'<div class="notice">Reading local records…</div>';
  prepareDefence(view);
  if(view==='hardware')prepareHardware();
  if(view==='pulse')preparePulse();
  if(view==='cookies')prepareCookies();
  navRestoreFields(restore);navTitle();
  if(paused){paused=false;pauseIcon()}
  refresh(true);
}
async function refresh(force=false){
  if(paused&&!force)return;
  const gen=generation;
  if(reading){if(force)setTimeout(()=>{if(generation===gen)refresh(true)},110);return}
  reading=true;
  try{
    if(view==='controls'&&!prefs){
      const next=await call('preferences');
      if(gen!==generation)return;
      prefs=next;renderPrefs();
    }
    const result=await call('read',{query,seconds,end:until});
    if(gen!==generation)return;
    if(result.error)throw Error(result.error);
    if(!result.frame)return;
    const tookOver=currentInfo?.companion&&!result.companion;
    currentInfo=result;$('#companion').hidden=!result.companion;
    if(tookOver){
      toast('Handover complete. This version is now recording.');
      if(view==='controls'){navigate('controls');return}
    }
    frame=result.frame;series=result.series||[];entries=result.entries||[];
    if(liveStream.at(-1)?.at!==frame.at)liveStream.push(frame.sample);
    liveStream=liveStream.slice(-60);
    status();render();navTitle();if(view!=='cookies')navFinish();
    globalThis.testReady=true;
  }catch(e){if(gen===generation)reportError(e.message)}
  finally{reading=false}
}
function render(){
  const content=$('#content');
  switch(view){
    case 'overview':overview();break;
    case 'defence':renderDefence();break;
    case 'hardware':renderHardware();break;
    case 'cookies':refreshCookies();break;
    case 'pulse':renderPulse();break;
    case 'ports':renderPorts();break;
    case 'advisories':break;
    case 'packets':case 'traffic':renderHistory();break;
    case 'health':content.innerHTML=health();break;
    case 'devices':content.innerHTML=devices();break;
    case 'controls':updatePrefsStatus();break;
    default:renderTable();
  }
}
function spark(values,color,id){
  if(values.length<2)return '';
  const max=Math.max(...values,1),min=Math.min(...values,0);
  let d=values.map((v,i)=>(i?'L':'M')+(i*102/(values.length-1)).toFixed(1)+' '+(39-34*(v-min)/(max-min)).toFixed(1)).join(' ');
  return `<svg class="spark" viewBox="0 0 102 42" preserveAspectRatio="none"><defs><linearGradient x2="0" y2="1" id="sp${id}"><stop stop-color="${color}" stop-opacity=".25"/><stop offset="1" stop-color="${color}" stop-opacity="0"/></linearGradient></defs><path d="${d}V42H0Z" fill="url(#sp${id})"/><path d="${d}" stroke="${color}" fill="none" stroke-width="1.6" stroke-linejoin="round" vector-effect="non-scaling-stroke"/></svg>`;
}
function metric(dest,ico,label,value,unit,color,values=[],suffix=''){
  return `<button class="metric" data-go="${dest}"><div><div class="row"><span class="centericon" style="color:${color}">${icon(ico)}</span>${label}</div><div class="num">${value}<small>${unit}</small></div></div>${spark(values,color,ico)}${suffix}</button>`;
}
const panelHead=(title,right='',ico='')=>`<div class="panelhead"><h2>${ico?icon(ico):''}${title}</h2>${right}</div>`;
const legend=(names,colors=palette)=>`<div class="legend">${names.map((n,i)=>`<span><i style="background:${colors[i]}"></i>${n}</span>`).join('')}</div>`;
function mix(active){
  let counts=new Map();
  active.forEach(x=>counts.set(x.process,(counts.get(x.process)||0)+1));
  let list=[...counts].sort((a,b)=>b[1]-a[1]);
  if(list.length>5)list=[...list.slice(0,4),['Other',list.slice(4).reduce((a,b)=>a+b[1],0)]];
  let at=0;
  const arcs=list.map(([name,n],i)=>{
    const length=n/active.length*100;
    let svg=`<circle cx="60" cy="60" r="50" stroke="${palette[i]}" pathLength="100" stroke-dasharray="${Math.max(length-.65,.35)} 100" stroke-dashoffset="${-at}" transform="rotate(-90 60 60)"/>`;
    at+=length;return svg;
  }).join('');
  return `<section class="panel mix">${panelHead('Connections by app',link('connections','Explore'))}
  <div class="mixbody"><div class="ring"><svg viewBox="0 0 120 120" fill="none" stroke-width="11"><circle cx="60" cy="60" r="50" stroke="#253141"/>${arcs}</svg><div><b>${active.length}</b><small>Established</small></div></div>
    <div class="mixlist">${list.map(([name,n],i)=>`<button data-go="connections" data-filter="${esc(name==='Other'?'':name)}"><span class="dot" style="color:${palette[i]}"></span><span class="truncate" title="${esc(name)}">${esc(name)}</span><b>${n}</b></button>`).join('')||'<small>No TCP peers observed</small>'}</div></div>
    <div class="chartfoot">${icon('globe')} Browser connections <b>${frame.sample.browsers}</b><span class="end">${active.length?Math.round(frame.sample.browsers/active.length*100):0}% of total</span></div></section>`;
}
function overview(){
  const s=frame.sample,stats=frame.stats;
  let data=series.length>liveStream.length&&seconds===300?series.slice(-50):liveStream;
  let active=frame.sockets.filter(x=>x.state==='Established').sort((a,b)=>(a.direction==='local')-(b.direction==='local')||Date.parse(b.since)-Date.parse(a.since));
  const down=quantity(s.rx/s.seconds),up=quantity(s.tx/s.seconds);
  const hdr=`<div class="metrics">
    ${metric('traffic','arrow-down','Download',down[0],down[1]+'/s',palette[0],data.map(v=>v.rx/v.seconds))}
    ${metric('traffic','arrow-up','Upload',up[0],up[1]+'/s',palette[1],data.map(v=>v.tx/v.seconds))}
    ${metric('connections','waypoints','Active TCP',s.connections,'',palette[2],data.map(v=>v.connections))}
    ${metric('alerts','shield-alert','Open alerts',stats.alerts,'',stats.alerts?'#ff7b83':palette[3],[],`<div class="end">${badge(stats.critical?'critical':stats.alerts?'high':'info',stats.critical?stats.critical+' critical':stats.alerts?'Review':'None open')}</div>`)}
  </div>`;
  let footer=`<div class="chartfoot"><span>Received <b>${bytes(total('rx'))}</b></span><span>Sent <b>${bytes(total('tx'))}</b></span>${link('traffic','Traffic history')}</div>`;
  let list=active.slice(0,12);
  rows=[...list,...entries];
  const stream=entries.slice(0,10).map((e,i)=>feedItem(e,i+list.length)).join('');
  $('#content').innerHTML=hdr+`<div class="split">
  <section class="panel">${panelHead('Network throughput',legend(['Download','Upload']))}<div class="plot" id="throughput"></div>${footer}</section>
  ${mix(active)}</div>
  <div class="split">
    <section class="panel">${panelHead('Live connections <span class="counter">'+active.length+'</span>',link('connections','View all'))}
      ${list.length?connectionTable(list,true):empty('No established connections','The list refreshes automatically.','network')}</section>
    <section class="panel">${panelHead('Activity feed',link('journal','Journal'))}${stream||empty('Waiting for events','Recent records will appear here.','activity')}</section>
  </div>`;
  plotDefs=[['throughput','rate',['Download','Upload'],palette]];
  drawPlots();
}
function feedItem(e,i){
  let ico=({Network:'waypoints',Files:'file',Defender:'shield-check',System:'monitor',Remote:'monitor-dot'})[e.source]||'activity';
  const color=e.severity==='info'?({Network:'blue',Files:'purple'}[e.source]||'mint'):e.severity==='notice'?'gold':'rose';
  let label=e.source==='Network'&&e.process?e.process+' · '+(e.ip||e.title):e.title;
  let detail=e.source==='Network'&&e.process?e.title:e.detail;
  return `<button class="feeditem" data-row="${i}"><span class="centericon ${color}">${icon(ico)}</span><div><b>${esc(label)}</b><small>${esc(detail)}</small></div><time>${time(e.at)}</time></button>`;
}

function total(field){
  let list=series.map(x=>x[field]).filter(x=>x!=null);
  return list.length?list.reduce((a,b)=>a+b,0):null;
}
function historyShell(){
  return `<section class="panel"><div class="controls"><span class="small muted">Window ending</span><input type="datetime-local" id="end-at" aria-label="Window ending">${button('now','Now','clock')}<span class="end muted small" id="range-desc"></span></div></section><div id="history" class="stack"></div>`;
}
function renderHistory(){
  const hasWeb=total('webRx')!=null,hasKeys=total('keys')!=null;
  $('#range-desc').textContent=(until?'Historical view':'Rolling window')+' · '+(series.length?stamp(series[0].at)+' – '+stamp(series.at(-1).at):'No observations');
  const chart=(id,title,labels,colors,foot,cls='')=>`<section class="panel">${panelHead(title,legend(labels,colors))}<div class="plot ${cls}" id="${id}"></div><div class="chartfoot">${foot}</div></section>`;
  const totals=(a,b)=>`<span>Received <b>${bytes(total(a))}</b></span><span>Sent <b>${bytes(total(b))}</b></span>`;
  if(view==='packets'){
    const count=x=>x==null?'—':x.toLocaleString();
    const data=[...series].reverse();
    const ptable='<table>'+ths(['Local time','Sampled','Packets in','Packets out','Received','Sent','Browser bytes','Keyboard active'])+'<tbody>'+data.map((s,i)=>
      '<tr tabindex="0" data-interval="'+(series.length-i-1)+'"><td class="mono">'+stamp(s.at)+'</td><td>'+duration(s.seconds)+'</td><td class="mono mint">'+count(s.packetsIn)+'</td><td class="mono blue">'+count(s.packetsOut)+'</td><td>'+bytes(s.rx)+'</td><td>'+bytes(s.tx)+'</td><td>'+bytes(s.webRx==null?null:s.webRx+s.webTx)+'</td><td>'+(s.keys==null?'—':duration(s.keys))+'</td></tr>').join('')+'</tbody></table>';
    const previous=$('#packet-list')?.scrollTop||0;
    $('#history').innerHTML=chart('pps','Packets per second',['Inbound','Outbound'],palette,
      '<span>Packets in <b>'+count(total('packetsIn'))+'</b></span><span>Packets out <b>'+count(total('packetsOut'))+'</b></span>'+link('transfers','Transfer catalog'))+
      '<section class="panel">'+panelHead('Interval catalog','<small>Only recorded samples · missing values shown as —</small>')+'<div class="tablebox" id="packet-list">'+ptable+'</div></section>'+
      '<p>Adapter counters and ETW measure different layers. Offloading and aggregation can change counts. Per-process detail is available only when transfer tracing was active.</p>';
    $('#packet-list').scrollTop=previous;
    plotDefs=[['pps','packets',['Inbound packets/s','Outbound packets/s'],palette]];drawPlots();return;
  }
  $('#history').innerHTML=chart('throughput','Network throughput',['Download','Upload'],palette,totals('rx','tx')+'<span class="end">Adapter counters</span>','tall')+
    chart('web','Browser traffic',['Received','Sent'],[palette[2],palette[3]],hasWeb?totals('webRx','webTx')+'<span>From available transfer samples</span>':`Enable the transfer catalog for browser byte counts. ${link('controls','Controls')}`,'short')+
    chart('keyboard','Keyboard activity',['Active seconds / interval'],[palette[0]],hasKeys?`<span>Observed activity <b>${duration(total('keys'))}</b></span> Keyboard events do not identify who was present.`:`Opt in to count seconds with keyboard activity. No key values are read. ${link('controls','Controls')}`,'short')+
    chart('sessions','Established TCP',['All processes','Browser processes'],[palette[1],palette[2]],'Mean observed connections per interval. Web browsers are identified by process name.','short')+
    `<p>Only observed data is shown. Review exact times in the transfer catalog and journal. Minutes replace detailed samples after the first hour. Incomplete coverage can reduce totals.</p>`;
  plotDefs=[['throughput','rate',['Download','Upload'],palette],['web','web',['Browser receive','Browser send'],[palette[2],palette[3]]],['keyboard','keys',['Active seconds'],[palette[0]]],['sessions','sessions',['All TCP','Browser TCP'],[palette[1],palette[2]]]];
  drawPlots();
}
function plotValues(s,mode){
  if(mode==='packets')return s.packetsIn==null?[null,null]:[s.packetsIn/s.seconds,s.packetsOut/s.seconds];
  if(mode==='keys')return [s.keys];
  if(mode==='sessions')return [s.connections,s.browsers];
  if(mode==='web')return s.webRx==null?[null,null]:[s.webRx/s.seconds,s.webTx/s.seconds];
  return [s.rx/s.seconds,s.tx/s.seconds];
}
function drawPlots(){
  for(const [id,mode,labels,colors] of plotDefs){
    const el=$('#'+id);if(!el)continue;
    const w=el.clientWidth,h=el.clientHeight,l=mode==='rate'||mode==='web'?87:52,top=12,bottom=h-24,right=w-10;
    const rate=mode==='rate'||mode==='web',fmt=v=>v==null?'No sample':rate?bytes(v,true):String(Math.round(v))+(mode==='keys'?'s':'');
    const vals=series.map(s=>plotValues(s,mode));
    if(!vals.some(row=>row[0]!=null)){
      el.innerHTML=empty('No samples in this window',mode==='keys'||mode==='web'?'Check the optional sensors under Controls.':'Try another time range or wait for a sample.','chart-area');el.onpointermove=null;continue;
    }
    const max=Math.max(1,...vals.flat().filter(n=>n!=null)),unit=Math.pow(10,Math.floor(Math.log10(max)));
    const peak=Math.max(4,Math.ceil(max/unit*1.08*2)/2*unit),steps=4;
    const finish=until||frame.at,begin=Math.max(finish-seconds*1000,Math.min(finish-12000,series[0].at)),span=Math.max(finish-begin,1);
    const x=t=>l+Math.max(0,Math.min(1,(t-begin)/span))*(right-l),y=v=>bottom-(bottom-top)*(v/peak);
    let svg=`<svg class="graph" viewBox="0 0 ${w} ${h}" role="img" aria-label="${labels.join(' and ')} over time">`;
    for(let i=0;i<=steps;i++){
      let val=peak*i/steps,pos=y(val);
      svg+=`<path class="grid" d="M${l} ${pos}H${right}"/><text text-anchor="end" x="${l-10}" y="${pos+4}">${fmt(val)}</text>`;
    }
    const ticks=Math.min(7,Math.max(2,Math.floor((right-l)/95)));
    for(let i=0;i<=ticks;i++){
      const t=begin+span*i/ticks;
      let label=span>86400000?new Date(t).toLocaleDateString(undefined,{month:'short',day:'numeric'}):span>3600000?time(t).slice(0,5):time(t);
      svg+=`<text x="${x(t)}" y="${h-3}" text-anchor="${i==0?'start':i===ticks?'end':'middle'}">${label}</text>`;
    }
    colors.slice(0,labels.length).forEach((c,j)=>{
      const gid=id+'g'+j;
      svg+=`<defs><linearGradient id="${gid}" x2="0" y2="1"><stop stop-color="${c}" stop-opacity=".26"/><stop offset="1" stop-color="${c}" stop-opacity=".012"/></linearGradient></defs>`;
      const gap=Math.max(6400,seconds*1000/180*2.4);
      let part=[];
      const flush=()=>{
        if(!part.length)return;
        let d=part.map(([px,py],i)=>`${i?'L':'M'}${px.toFixed(1)} ${py.toFixed(1)}`).join('');
        svg+=`<path d="${d}V${bottom}H${part[0][0]}Z" fill="url(#${gid})"/><path d="${d}" stroke="${c}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" fill="none"/>`;
        if(part.length===1||part.at(-1)[0]===right)svg+=`<circle cx="${part.at(-1)[0]}" cy="${part.at(-1)[1]}" r="3" fill="${c}"/>`;
        part=[];
      };
      series.forEach((s,i)=>{
        const v=vals[i][j];
        if(v==null||(i&&s.at-series[i-1].at>gap&&s.at-series[i-1].at>Math.max(2,s.seconds)*1800))flush();
        if(v==null)return;
        if(mode==='keys')svg+=`<rect x="${x(s.at)-1.5}" y="${y(v)}" width="${Math.max(2,Math.min(10,(right-l)/series.length*.7))}" height="${Math.max(.6,bottom-y(v))}" fill="${c}" opacity=".85" rx="1"/>`;
        else part.push([x(s.at),y(v)]);
      });flush();
    });
    el.innerHTML=svg+`<path class="cursor" stroke="#6c829a" stroke-dasharray="4 3"/></svg>`;
    el.onpointermove=e=>{
      const pos=e.clientX-el.getBoundingClientRect().left;
      let idx=0;
      for(let i=1;i<series.length;i++)if(Math.abs(x(series[i].at)-pos)<Math.abs(x(series[idx].at)-pos))idx=i;
      el.querySelector('.cursor').setAttribute('d',`M${x(series[idx].at)} ${top}V${bottom}`);
      let tip=$('#tip');tip.hidden=false;tip.style.left=Math.max(8,Math.min(innerWidth-243,e.clientX+14))+'px';tip.style.top=Math.min(innerHeight-125,e.clientY+14)+'px';
      tip.innerHTML='<b>'+stamp(series[idx].at)+'</b>'+labels.map((t,j)=>`<div style="color:${colors[j]}">${t} · ${fmt(vals[idx][j])}</div>`).join('');
    };
    el.onpointerleave=()=>{$('#tip').hidden=true;el.querySelector('.cursor')?.removeAttribute('d')};
  }
}
const proc=r=>`<div class="proc"><span class="centericon ${r.browser?'web':''}">${icon(r.browser?'globe':r.pid===4?'cpu':'app-window')}</span><span class="truncate" title="${esc(r.process)}">${esc(r.process)}</span></div>`;
function direction(d){
  const text=({unknown:'Unknown',listen:'Listener',bound:'Bound'})[d]||cap(d);
  return `<span class="pill ${esc(d)}">${d==='inbound'?icon('arrow-down-left'):d==='outbound'?icon('arrow-up-right'):''}${esc(text)}</span>`;
}
const ths=arr=>'<thead><tr>'+arr.map(x=>'<th>'+x+'</th>').join('')+'</tr></thead>';
const tr=(idx,t)=>`<tr tabindex="0" data-row="${idx}">${t}</tr>`;
function connectionTable(data,simple=false){
  let head=simple?'<thead><tr><th>Process</th><th>Remote endpoint</th><th class="optional">Protocol</th><th>Direction</th><th class="overextra">Observed</th></tr></thead>':ths(['Process','PID','Protocol','Local endpoint','Remote endpoint','Direction','State','Risk','Observed']);
  return `<table>${head}<tbody>${data.map((r,i)=>{
    let age=duration((frame.at-Date.parse(r.since))/1000),remote=esc(endpoint(r.remoteIp,r.remotePort));
    return tr(i,simple?`<td>${proc(r)}</td><td class="mono">${remote}</td><td class="optional">${esc(r.protocol)}</td><td>${direction(r.direction)}</td><td class="overextra mono muted">${age}</td>`:
      `<td>${proc(r)}</td><td class="mono">${r.pid}</td><td>${esc(r.protocol)}</td><td class="mono">${esc(endpoint(r.localIp,r.localPort))}</td><td class="mono">${remote}</td><td>${direction(r.direction)}</td><td>${esc(r.state)}</td><td>${badge(r.risk)}</td><td class="mono">${age}</td>`)
  }).join('')}</tbody></table>`
}
function eventTable(data){
  return `<table>${ths(['Local time','Level','Source','Event','Process or address','Evidence'])}<tbody>${data.map((e,i)=>tr(i,`<td class="mono">${stamp(e.at)}</td><td>${badge(e.severity)}${e.reviewed?' <span class="mint" title="Reviewed">✓</span>':''}</td><td>${esc(e.source)}</td><td>${esc(e.title)}</td><td>${esc(e.process||e.ip||'—')}</td><td>${esc(e.detail)}</td>`)).join('')}</tbody></table>`
}
function transferTable(data){
  return `<table>${ths(['Local time','Process','PID','Protocol','Direction','Local endpoint','Remote endpoint','Events','Bytes'])}<tbody>${data.map((r,i)=>tr(i,`<td class="mono">${stamp(r.at)}</td><td>${esc(r.process)}</td><td class="mono">${r.pid}</td><td>${esc(r.protocol)}</td><td>${direction(r.direction)}</td><td class="mono">${esc(endpoint(r.localIp,r.localPort))}</td><td class="mono">${esc(endpoint(r.remoteIp,r.remotePort))}</td><td>${r.count}</td><td>${bytes(r.bytes)}</td>`)).join('')}</tbody></table>`;
}
function tableShell(){
  const live=view==='connections',flows=view==='transfers';
  let opts=live?[['active','Established'],['','All sockets'],['browser','Browsers'],['other','Non-browser TCP'],['inbound','Likely inbound'],['outbound','Likely outbound'],['local','Same computer'],['listen','TCP listeners'],['bound','UDP bindings'],['risk','Flagged peers']]:
    view==='alerts'?[['','All alerts'],['open','Unreviewed'],['reviewed','Reviewed'],['critical','Critical'],['high','High']]:
      [['','All levels'],['info','Info'],['notice','Notice'],['high','High'],['critical','Critical']];
  return `<div id="notice" hidden></div>
  <section class="panel">
  <div class="controls">
    <div class="search">${icon('search')}<input class="input" id="search" aria-label="Search" type="search" maxlength="150" placeholder="${live||flows?'Search process, PID, port or IP':'Search event, process, path or IP'}" value="${esc(query.text)}"></div>
    ${flows?'':`<select aria-label="Filter" id="level">${opts.map(([v,t])=>`<option value="${v}">${t}</option>`).join('')}</select>`}
    ${live?link('journal','Event history'):`<span class="muted small">From</span><input type="datetime-local" id="from" aria-label="From"><span class="muted small">To</span><input type="datetime-local" id="to" aria-label="To">`}
    ${button('reset','Reset','refresh-cw')}
  </div><div id="table" class="tablebox"></div><div id="page" class="pagebar"></div></section>
  <p id="explain" class="small"></p>`;
}
function showNote(text,target,label,caution=true){
  let el=$('#notice');el.hidden=!text;
  el.className='notice'+(caution?' caution':'');
  el.innerHTML=text?icon('info')+'<span>'+esc(text)+'</span>'+(target?link(target,label):''):'';
}
function renderTable(){
  const live=view==='connections',flows=view==='transfers',el=$('#table');
  const find=name=>frame.health.find(h=>h.name===name);
  const notes={remote:'Windows Security',files:'File access audit',transfers:'Transfer catalog'};
  let sensor=find(notes[view]);
  if(view==='remote'||view==='files')showAuditStatus(view,frame.health,currentInfo.audit,currentInfo.companion);
  else if(sensor&&sensor.state!=='ok')showNote(sensor.name+' · '+sensor.detail,flows?'controls':'health',flows?'Controls':'Coverage');
  else if(currentInfo?.companion&&notes[view])showNote('The earlier version is recording these events. Check its Sensor health for any gaps.','health','Coverage',false);
  else if(view==='alerts'&&currentInfo.companion)showNote('This list comes from the earlier recorder. Check Port activity and Hardware health for companion findings.','hardware','Hardware health',false);
  else if(view==='alerts')showNote(`${frame.stats.alerts} open · ${frame.stats.critical} critical. Alerts are evidence to check. Gaps in sensor coverage may hide other activity.`,'health','Sensor health',false);
  else if(live)showNote('Direction is inferred from TCP state and ports. A listener does not establish that someone connected. Browser labels use process names.','health','Coverage',false);
  else showNote('');
  let data=entries;
  if(live){
    data=frame.sockets.filter(r=>{
      if(query.text&&!([r.process,r.pid,r.protocol,r.remoteIp,r.remotePort,r.localIp,r.localPort,r.path,r.state,r.direction].join(' ').toLowerCase().includes(query.text.toLowerCase())))return false;
      switch(query.level){
        case 'active':return r.state==='Established';
        case 'browser':return r.browser;
        case 'other':return !r.browser&&r.state==='Established';
        case 'risk':return r.risk!=='info';
        case '':return true;
        default:return r.direction===query.level;
      }
    }).sort((a,b)=>Date.parse(b.since)-Date.parse(a.since));
    if(data.length<=query.offset)query.offset=0;
  }
  const start=live?query.offset:0;
  rows=data.slice(start,start+150);
  const scroll=el.scrollTop,sx=el.scrollLeft;
  el.innerHTML=rows.length?(live?connectionTable(rows):flows?transferTable(rows):eventTable(rows)):
    empty(view==='alerts'?'No matching alerts':view==='remote'?'No matching remote activity':'No matching records',flows?'Only available transfer metadata is stored. Check the selected period and capture status.':view==='remote'?'This view only lists remote events that match your filters. Local sign-ins are excluded.':'Check the selected filters, time range and sensor access.','search');
  el.scrollTop=scroll;el.scrollLeft=sx;
  $('#page').innerHTML=`<span>${rows.length?`${query.offset+1}–${query.offset+rows.length}`:'0'}${live?' of '+data.length:''} records · Select a row for details</span><div class="row"><button data-action="prev" class="btn" ${query.offset===0?'disabled':''}>${icon('chevron-left')} Newer</button><button data-action="next" class="btn" ${data.length<=start+150?'disabled':''}>Older ${icon('chevron-right')}</button></div>`;
  $('#explain').textContent=flows?'Transport events may combine multiple packets. This catalog has no payloads, decrypted content or URLs.':view==='files'?'Only selected folders are monitored. File change notifications do not identify the actor. An audited access event has a Windows event ID.':live?'Observed duration starts when this monitor first saw a socket. Brief connections between polls can be missed.':view==='remote'?'Network logons can occur during normal file or printer sharing. Check account, time, event ID and source before drawing conclusions.':'Times use this computer’s local time. Export saves the current page as a JSON file outside automatic retention.';
  if(currentInfo.companion && ['files','remote'].includes(view))$('#explain').prepend('The earlier version records this history. ');
}

function devices(){
  const adapters=frame.adapters.map(a=>`<div class="adapter"><div class="between"><h3>${esc(a.name)}</h3><small>${a.speedMbps>0?a.speedMbps.toLocaleString()+' Mbps':'Speed unavailable'}</small></div>
  <p>Addresses　<span class="mono">${esc(a.addresses||'—')}</span></p><p>Gateway　<span class="mono">${esc(a.gateways||'—')}</span></p><p>DNS　<span class="mono">${esc(a.dns||'—')}</span></p>
  <p class="row"><span class="mint">↓ ${bytes(a.receivedBytes/frame.sample.seconds,true)}</span><span class="blue">↑ ${bytes(a.sentBytes/frame.sample.seconds,true)}</span></p></div>`).join('');
  const neighbors=frame.neighbors.map(n=>`<tr><td class="mono">${esc(n.ip)}</td><td class="mono">${esc(n.mac)}</td><td>${esc(n.state)}</td><td>${esc(n.adapter)}</td></tr>`).join('');
  return `<div class="half"><section class="panel">${panelHead('Active adapters','','ethernet-port')}${adapters||empty('No adapters','Check your network settings.')}</section>
    <section class="panel">${panelHead('Neighbor cache',`<small>${frame.neighbors.length} entries</small>`,'network')}<div class="tablebox"><table>${ths(['IP address','Hardware address','State','Adapter'])}<tbody>${neighbors}</tbody></table></div></section></div>`;
}
function health(){
  const {stats,health}=frame;
  return `<section class="panel">${panelHead('Local monitor',link('controls','Controls'),'shield-check')}
    <div class="chartfoot"><span>Host <b>${esc(frame.host)}</b></span><span>Uptime <b>${duration((frame.at-frame.started)/1000)}</b></span>
    <span>Local database + WAL <b>${bytes(stats.sizeBytes)}</b></span><span>History from <b>${stats.oldest?stamp(stats.oldest):'—'}</b></span></div>
    <div class="chartfoot" id="resources">${usageText()}</div>
    ${health.map(h=>`<div class="healthrow"><b>${esc(h.name)}</b>${badge(h.state==='info'?'blue':h.state,h.state==='ok'?'Active':h.state==='info'&&h.name==='File access audit'?'Listening':cap(h.state))}<p>${esc(h.detail)}</p></div>`).join('')}
    </section>${policyCard(currentInfo.audit)}`;
}
function renderPrefs(){
  const c=prefs.config;
  const option=(field,label,desc,on=c[field])=>`<label class="option"><div><b>${label}</b><p>${desc}</p></div><input type="checkbox" id="opt-${field}" ${on?'checked':''}></label>`;
  $('#content').innerHTML=`<div class="half"><div class="stack">
    <section class="panel">${panelHead('Monitoring','','settings-2')}
      ${option('transfers','TCP and UDP transfer catalog','Uses Windows ETW for transport metadata and browser byte counts. Requires an administrator session. No payloads.')}
      ${option('keyboard','Keyboard activity','Record seconds with keyboard activity across this desktop session. No key codes, typed characters or application names.')}
      ${option('popups','Desktop alerts','Show a notification without taking keyboard focus. Account and address details stay inside the app.')}
      ${option('criticalOnly','Quiet mode','Only critical events interrupt work. High alerts stay in the Alerts list.')}
      ${option('economy','Low resource mode','Refresh visible charts less often while keeping background checks on schedule.')}
      ${option('startup','Start at sign-in','Open this copy of Watchtower with Windows under your account, with standard privileges.',prefs.startup)}
      <div class="setting"><div><b>History limit</b><p>1–30 days. Size limits can shorten retention. Reducing the limit deletes older records.</p></div>
        <div class="row"><input type="number" min="1" max="30" id="days" value="${c.days}" aria-label="Retention days" style="width:67px">days</div></div>
    </section>
    <section class="panel">${panelHead('Online resources','','cloud-download')}
      <div class="setting"><div><b>Spamhaus DROP</b><p id="drop-status"></p><p>Download both lists from The Spamhaus Project. Matching runs locally for 48 hours. No observed addresses are sent. Review the DROP terms before using this feed.</p></div>${button('download','Get lists','download')}</div>
      <div class="setting"><div><b>Microsoft Defender</b><p id="signature-status"></p><p>Ask the installed Defender client to refresh signatures. Requires administrator access.</p></div>${button('signatures','Update','refresh-cw')}</div>
      <div class="setting"><div><b>Component versions</b><p>Check Microsoft and NuGet for updates to .NET and four libraries. No activity data is sent.</p><p id="versions" style="white-space:pre-line"></p></div>${button('versions','Check','refresh-cw')}</div>
      <div class="inset"><p>Watchtower ${esc(appVersion)} · No automatic app or feed downloads. Windows manages its own updates.</p></div>
    </section></div>
    <div class="stack">
      <section class="panel">${panelHead('Monitored folders',button('folder','Add folder','folder-plus'),'folder')}
        <div class="inset"><p>Watch local folders and their subfolders for changes. For evidence of reads, see the included Windows auditing guide.</p><div id="folders"></div></div>
      </section>
      <section class="panel">${panelHead('Trusted source addresses','','user-round-check')}
        <div class="inset"><p>One exact IPv4 or IPv6 address per line. Only add a source you have verified. This reduces some remote alerts and never changes firewall rules. Addresses may be reassigned.</p>
        <textarea rows="5" aria-label="Trusted addresses" spellcheck="false" id="trusted" placeholder="No trusted sources">${esc(c.trusted.join('\n'))}</textarea></div></section>
      <section class="panel">${panelHead('Local storage','','database')}
        <div class="inset"><p class="mono" style="overflow-wrap:anywhere">${esc(prefs.directory)}</p><p>Records may include sensitive IPs, account names and file paths. The main SQLite database is limited to 512 MiB. Exports and runtime files are separate.</p></div>
      </section>
      <section class="panel">${panelHead('Desktop windows','','panels-top-left')}
        <div class="setting"><div><b>Restore the default layout</b><p>Save positions and current views from the title bar using the columns icon. Reset to open only the overview next time.</p></div>${button('forgetLayout','Reset','refresh-cw')}</div>
        <div class="setting"><div><b>Preview alert</b><p>Show a sample notification without creating an incident.</p></div>${button('testPopup','Test','bell')}</div>
      </section>
    </div>
  </div>`;
  showFolders();updatePrefsStatus();
  if(prefs.companion){
    $('#content').insertAdjacentHTML('afterbegin','<div class="notice">The earlier version is recording. Change its preferences there. These controls unlock when it exits.</div>');
    all('#content input,#content textarea,#content [data-remove],#content [data-action="download"],#content [data-action="folder"],#actions [data-action="save"]').forEach(el=>el.disabled=true);
  }
}
function updatePrefsStatus(){
  if(!frame||!prefs)return;
  $('#drop-status').textContent=prefs.companion?'Managed by the earlier version.':frame.health.find(h=>h.name==='Spamhaus DROP')?.detail||'Checking…';
  $('#signature-status').textContent=frame.health.find(h=>h.name==='Defender signatures')?.detail||'Checking…';
}
function showFolders(){
  $('#folders').innerHTML=prefs.config.folders.map((f,i)=>`<div class="folder between mono">${esc(f)}<button class="iconbtn" data-remove="${i}" title="Remove from monitoring">${icon('x')}</button></div>`).join('')||'<p>No folders selected.</p>';
}
function values(items){return '<dl>'+Object.entries(items).map(([k,v])=>v==null||v===''?'':`<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')+'</dl>'}
function openRow(row){
  if(!row)return;
  currentModal=row;pendingLookup++;
  let finding=!!row.severity,flow=!!row.count,ip=row.ip||row.remoteIp;
  let fields=finding?{'Observed':stamp(row.at),'Source':row.source,'Remote IP':ip,'Process':row.process,'Path':row.path,'Review':row.reviewed?'Reviewed':null}:
    {'Process':row.process,'PID':row.pid,'Executable':row.path,'Protocol':row.protocol,'State':row.state,
    'Local endpoint':endpoint(row.localIp,row.localPort),'Remote endpoint':endpoint(ip,row.remotePort),'Direction':cap(row.direction),
    'First observed':row.since?stamp(row.since):null,'Transfer time':flow?stamp(row.at):null,'Transfer events':row.count,'Bytes':row.bytes};
  let actions='';
  if(row.source==='Port activity')actions+=link('pulse','Port activity');
  if(row.source==='Hardware')actions+=link('hardware','Hardware health');
  if(finding&&!row.reviewed&&['high','critical'].includes(row.severity))actions+=currentInfo?.companion?button('handover','Review in the recorder','info'):button('review','Mark reviewed','check','primary');
  if(ip)actions+=button('related','Related events','history');
  if(ip&&!/^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|::1$|fe[89ab]|f[cd])/i.test(ip))
    actions+=`<div style="width:100%"><p>RDAP sends this public IP to its regional registry and fetches the registry directory from IANA. The registration identifies an address allocation. It cannot establish who used it.</p><div style="margin-top:12px">${button('lookup','Look up IP registration','globe')}</div><div id="rdap"></div></div>`;
  const d=$('#detail');
  d.innerHTML=panelHead(esc(row.title||(flow?'Transfer details':'Socket details')),`<button class="iconbtn" data-action="close" title="Close">${icon('x')}</button>`)+
    `<div class="pad">${finding?badge(row.severity):flow?direction(row.direction):badge(row.risk)}${values(fields)}
    <p>${esc(row.detail||(flow?'Windows can combine packets into a single transport event.':'Socket direction is inferred. Process names alone do not establish identity or trust.'))}</p>
    ${row.source!=='Hardware'&&['critical','high'].includes(row.severity||row.risk)?'<p style="margin-top:12px">Check the account, process path and time against an expected session. If you confirm unexpected access, disconnect this host from the network and investigate from a trusted device. Marking reviewed only updates this journal.</p>':''}
    <div class="row" style="margin-top:18px">${actions}</div></div>`;
  d.showModal();d.scrollTop=0;
}
function pauseIcon(){
  $('#pause').innerHTML=icon(paused?'play':'pause');$('#pause').title=paused?'Resume display':'Pause this display. Monitoring continues.';
}
function resetOffset(){query.offset=0;navTitle();generation++;refresh(true)}
async function act(name,b){
  if(name.startsWith('ck-'))return cookieAction(name,b);
  if(name.startsWith('pa-'))return pulseAction(name,b);
  if(name.startsWith('hw-'))return hardwareAction(name,b);
  switch(name){
    case 'audit-details':case 'audit-verify':await checkAudit(name==='audit-verify');break;
    case 'sidebar':document.body.classList.toggle('collapsed');requestAnimationFrame(drawPlots);break;
    case 'pause':paused=!paused;generation++;pauseIcon();status();if(!paused)refresh(true);break;
    case 'pin':{let on=await call('pin');b.innerHTML=icon(on?'pin-off':'pin');b.classList.toggle('mint',on);b.title=on?'Release from top':'Keep this window on top';break}
    case 'pop':await call('pop',{view});break;
    case 'layout':case 'forgetLayout':case 'testPopup':toast(await call(name));break;
    case 'versions':{
      const out=$('#versions');out.textContent='Checking versions…';
      try{out.textContent=await call('versions')}catch(e){out.textContent=e.message}break
    }
    case 'tray':await call('tray');break;
    case 'prev':query.offset=Math.max(0,query.offset-150);if(!query.offset&&!$('#to')?.value)query.end=0;generation++;refresh(true);break;
    case 'next':query.offset+=150;if(!query.end&&view!=='connections')query.end=Date.now();generation++;refresh(true);break;
    case 'reset':navigate(view);break;
    case 'now':until=0;$('#end-at').value='';generation++;refresh(true);break;
    case 'close':$('#detail').close();break;
    case 'related':navigate('journal',currentModal.ip||currentModal.remoteIp);break;
    case 'review':{let status=await call('review',{entry:currentModal.id});$('#detail').close();toast(status);refresh(true);break}
    case 'lookup':{
      let req=++pendingLookup,el=$('#rdap');el.innerHTML='<p>Checking the registry…</p>';
      try{
        const r=await call('lookup',{ip:currentModal.ip||currentModal.remoteIp});
        if(req===pendingLookup)el.innerHTML=values({'Network':r.name,'Handle':r.handle,'Country field':r.country,'Range':r.start+' – '+r.end,'Registry':r.registry,'Retrieved':stamp(r.retrieved)});
      }catch(e){el.textContent=e.message}
      $('#detail').scrollTop=$('#detail').scrollHeight;break
    }
    case 'save':{
      let config={days:Number($('#days').value),trusted:$('#trusted').value.split(/\s+/).filter(Boolean),folders:prefs.config.folders};
      for(const id of ['transfers','keyboard','popups','criticalOnly','economy'])config[id]=$('#opt-'+id).checked;
      if(!Number.isInteger(config.days)||config.days<1||config.days>30)throw Error('Choose a whole number between 1 and 30 days.');
      toast(await call('save',{config,startup:$('#opt-startup').checked}));break
    }
    case 'folder':{
      let folder=await call('folder');if(folder&&prefs&&!prefs.config.folders.includes(folder)){prefs.config.folders.push(folder);showFolders()}break
    }
    case 'export':toast(await call('export',{query}));break;
    case 'download':case 'signatures':{
      const old=b.innerHTML;b.textContent='Waiting…';
      try{toast(await call(name))}finally{b.innerHTML=old}break
    }
    default:await defenceAction(name,b);break;
  }
}
document.addEventListener('click',async e=>{
  const b=e.target.closest('button,[data-row],[data-interval],[data-port],[data-advisory],#warning');if(!b)return;
  const d=b.dataset;
  if(d.interval!=null){
    const s=series[Number(d.interval)];
    navigate('transfers');
    query.start=s.windowStart??Math.round(s.at-s.seconds*1000);
    query.end=s.windowEnd??s.at;
    $('#from').step='0.001';$('#to').step='0.001';
    $('#from').value=dateInput(query.start)+':'+pad(new Date(query.start).getSeconds())+'.'+String(query.start%1000).padStart(3,'0');
    $('#to').value=dateInput(query.end)+':'+pad(new Date(query.end).getSeconds())+'.'+String(query.end%1000).padStart(3,'0');
    resetOffset();return;
  }
  if(d.go)return navigate(d.go,d.filter||'');
  if(d.row!=null)return openRow(rows[Number(d.row)]);
  if(d.remove!=null){prefs.config.folders.splice(+d.remove,1);showFolders();return}
  if(d.period){
    seconds=+d.period;$('#actions').innerHTML=rangeTabs();generation++;refresh(true);return;
  }
  if(b.id==='warning'&&d.to!=='pause')return navigate(d.to);
  const cmd=d.action||d.to;
  if(cmd){
    b.disabled=true;
    try{await act(cmd,b)}catch(e){if($('#detail').open)dialogError(e.message);else toast(e.message,true)}finally{b.disabled=false}
  }
});
document.addEventListener('keydown',e=>{
  if(e.key==='Enter'&&e.target.matches('tr[data-row],tr[data-interval],tr[data-port],tr[data-advisory]'))e.target.click();
  if(e.key==='Escape'&&innerWidth<=1040)document.body.classList.add('collapsed');
});
document.addEventListener('input',e=>{
  if(e.target.id==='search'){clearTimeout(searchTimer);searchTimer=setTimeout(()=>{query.text=e.target.value;resetOffset()},320)}
});
document.addEventListener('change',e=>{
  const {id,value}=e.target;
  if(id==='level'){query.level=value;resetOffset()}
  if(id==='end-at'){until=value?new Date(value).getTime()+59999:0;generation++;refresh(true)}
  if(id==='from'||id==='to'){
    query.start=$('#from').value?new Date($('#from').value).getTime():0;
    query.end=$('#to').value?new Date($('#to').value).getTime()+($('#to').step==='0.001'?0:59999):0;
    resetOffset();
  }
});
window.addEventListener('resize',()=>requestAnimationFrame(drawPlots));
$('main').addEventListener('scroll',()=>$('#tip').hidden=true);
async function init(){
  const data=await call('init');
  appVersion=data.version;
  $('#companion').hidden=!data.companion;
  isMain=data.main;
  if(!isMain)document.body.classList.add('detached');
  if(!isMain||innerWidth<=1040)document.body.classList.add('collapsed');
  buildNav();
  if(data.pinned){$('#pin').classList.add('mint');$('#pin').title='Release from top';$('#pin').innerHTML=icon('pin-off')}
  navigate(data.view);
  let last=0;
  tick();setInterval(()=>{
    if(document.hidden||appHidden)return;
    tick();
    const calm=['controls','advisories','devices','health'].includes(view)||query.end||query.offset||until||query.text;
    const interval=!frame?900:calm?9000:currentInfo?.economy||currentInfo?.companion?3900:1900;
    if(!paused&&performance.now()-last>=interval){last=performance.now();refresh()}
  },1000);
  document.addEventListener('visibilitychange',()=>{if(!document.hidden&&!appHidden)refresh()});
}
init();

