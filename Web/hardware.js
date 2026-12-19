'use strict';
let hwHours=24,hwScope='all',hwShown='',hwRows=[],hwMark=0,hwSelection=null;
const hwNumber=n=>n.toLocaleString();
const hwSize=n=>n>=1e12?(n/1e12).toLocaleString(undefined,{maximumFractionDigits:2})+' TB':
  n>0?(n/1e9).toLocaleString(undefined,{maximumFractionDigits:1})+' GB':'';
const hwMeta=d=>['Disk '+d.number,d.connection,hwSize(d.bytes)].filter(Boolean).join(' · ');
const hwId=d=>d.letters.join(' ')||'Disk '+d.number;
const hwDrive=(s,g)=>s.drives.find(d=>d.number===g.disk||g.volume&&d.letters.includes(g.volume));
const hwScopeOf=(s,g)=>String(hwDrive(s,g)?.number??'other');
const hwRange=h=>h===1?'1 hour':h===24?'24 hours':(h/24)+' days';
const hwLabel=t=>new Date(t).toLocaleDateString(undefined,{day:'2-digit',month:'short'});
const hwCauses={
  7:['Bad block reported','Windows found part of the disk it could not use reliably.','Protect important files before running any diagnostics. A repeated bad block warrants replacement advice.'],
  11:['Drive communication error','The computer had trouble talking to a storage device.','A drive, a controller, power or the connection can all play a part. Check your backup first.'],
  15:['Drive was not ready','A device did not respond as ready. This can happen when a drive wakes up or disconnects.','If it keeps happening, protect the data and check power and connections.'],
  51:['Data transfer interrupted','Windows hit an error moving data. Ordinary file access can cause this report, even when Windows mentions paging.','Check your backup and look for repeated transfers or failed saves around the same time.'],
  55:['File system damage reported','Windows detected damage to the records it uses to organise files.','Stop writing to this volume. Get help preserving the data before trying repair tools.'],
  98:['File system needs attention','Windows reported a problem during a check of a volume.','Check that your backup works before following any repair suggestion. Read the matching NTFS entry in Event Viewer for specifics.'],
  129:['Storage connection reset','Windows reset a storage connection after a delay. Several drives may share a controller.','Compare the time with other events. The controller name alone cannot tell you which drive was involved.'],
  140:['File system log write failed','Windows could not save its record of changes to the drive. If those records are incomplete, some files or folders could become unreadable.','Save new work elsewhere. Check an independent backup before further use. This event cannot tell you which files were affected.'],
  153:['Drive request retried','Windows tried a read or write again after a delay or error. A retry can succeed.','Check for repeated delays, resets or failed operations at the same time. Make sure you have a separate backup.'],
  154:['Drive operation failed','Windows could not complete a read or write because a hardware error was reported. One save can generate many reports.','Stop saving to the affected device. Check your backup first. The drive, its enclosure, cable, USB port or power supply could be involved.'],
  157:['Drive disappeared','Windows lost contact with a drive unexpectedly.','Consider whether it was unplugged at this time. If it disconnects on its own, protect your files before checking connections.'],
  41:['Unexpected shutdown','The computer restarted after an incomplete shutdown. It may have lost power, frozen or crashed.','Check earlier events and whether anyone forced a restart. A single shutdown does not identify a faulty power supply.']
};
function hwExplain(g){
  if(g.source==='WHEA')return g.severe?
    ['Serious hardware fault','A component reported a serious hardware error to Windows. The event number alone cannot isolate the faulty part.','Save open work. Record the event number and time. Ask the computer maker or a technician to review the matching WHEA-Logger entry.']:
    ['Corrected hardware error','Windows received a report that a hardware problem was corrected.','Keep a backup. If reports continue, ask a technician to check the matching WHEA-Logger entries.'];
  return hwCauses[g.code]||['Hardware report','Windows logged a hardware event.','Check the event number and time in Event Viewer.'];
}
function prepareHardware(){
  hwScope='all';hwHours=24;hwShown='';hwRows=[];hwSelection=null;
  $('#actions').innerHTML=button('hw-refresh','Check again','refresh-cw')+button('hw-copy','Copy summary','copy');
}
function hwHero(s){
  const g=s.groups.find(x=>x.severe&&x.recent)||s.groups.find(x=>x.storage&&x.recent>=3)||s.groups.find(x=>x.severe)||s.groups[0];
  const d=g&&hwDrive(s,g),live=g?.recent>0&&!s.unavailable;
  let level='blue',head='No selected hardware events found',note='Some failures happen without warning. Keep a verified backup on a different device.';
  if(!s.checkedAt){head='Windows reports unavailable';note='Watchtower will try the System log again automatically. No drive health conclusion is available.';level='gold'}
  else if(g?.storage&&g.severe){
    const target=d?hwId(d):g.target;
    level=live?'rose':'gold';
    head=live?'Protect your files now':'Review a previous storage failure';
    const device=d?[hwId(d),d.model,hwMeta(d)].join('  ·  '):target;
    note=`<b>${esc(device)}</b><br>Windows reported a storage failure. Save new work elsewhere. Check your backup before repairs or scans.`;
  }else if(g){
    level=live&&g.severe?'rose':'gold';head=hwExplain(g)[0];note=esc(hwExplain(g)[1]);
  }
  const last=g?.windows.at(-1).last;
  return `<section class="hw-hero ${level}">
    <span class="hw-symbol">${icon(g?.severe?'triangle-alert':g?'circle-alert':'activity')}</span>
    <div><div class="hw-head"><h2>${esc(head)}</h2>${g?`<span>${hwScope==='all'?'':'All hardware · '}Last reported ${esc(stamp(last))}</span>`:''}</div><p>${note}</p></div>
    <button data-action="hw-help" class="btn">${icon('book-open')}What should I do?</button>
  </section>`;
}
function hwDevices(s){
  const rows=s.drives.map(d=>{
    const groups=s.groups.filter(g=>hwScopeOf(s,g)===String(d.number));
    const rank=groups.some(g=>g.severe&&g.recent)?3:groups.some(g=>g.severe)?2:groups.length?1:0;
    return {d,rank};
  }).sort((a,b)=>b.rank-a.rank||a.d.number-b.d.number);
  const choice=(key,body,tip='')=>`<button class="hw-choice" data-action="hw-drive" data-scope="${key}" title="${esc(tip)}" aria-pressed="${key===hwScope}">${body}</button>`;
  return `<section class="panel hw-drives">
    ${panelHead('Drives',`<span class="muted small">${s.drives.length} identified</span>`,'hard-drive')}
    <div class="hw-list">${choice('all',icon('layers')+'<b>All hardware</b>'+icon('chevron-right'),'Include other PC and controller events')}
    ${rows.map(({d,rank})=>choice(String(d.number),`<span class="hw-letter">${esc(d.letters.join(' ')||'#'+d.number)}</span>
      <span class="truncate"><b class="truncate">${esc(d.model)}</b><small>${esc(hwMeta(d))}</small></span>
      ${rank?`<span class="${rank===3&&!s.unavailable?'rose':'gold'}">${icon('triangle-alert')}</span>`:''}`,
      [d.model,d.status,hwMeta(d),rank?'Reports in available history':'No matching reports in available history'].join(' · '))).join('')}
    ${s.groups.some(g=>hwScopeOf(s,g)==='other')?choice('other',icon('cpu')+'<b>PC &amp; unassigned events</b>'+icon('chevron-right'),'Includes resets without a specific drive'):''}</div>
    <p>Filters use current drive letters and the last reported models. Windows can reuse disk numbers. A quiet log cannot prove a drive is healthy.</p></section>`;
}
function hwChart(s,items,scope){
  const bins=Array(hwHours===1?30:hwHours===24?24:28).fill(0),urgent=bins.slice();
  let count=0,recent=0,peak=0;
  for(const {g,p} of items){
    p.bins.forEach((n,i)=>{bins[i]+=n;if(g.severe)urgent[i]+=n});
    count+=p.count;recent+=g.recent;
  }
  peak=Math.max(...bins);
  const step=hwHours*3600000/bins.length,start=s.checkedAt-hwHours*3600000;
  const tick=t=>hwHours>24?hwLabel(t):time(t).slice(0,5);
  const interval=hwHours===1?'2 minutes':hwHours===24?'1 hour':'6 hours';
  const bars=bins.map((n,i)=>{
    const a=start+i*step,b=a+step;
    const tip=`${stamp(a)} – ${stamp(b)} · ${hwNumber(n)} reports · ${hwNumber(urgent[i])} serious`;
    const barHeight=n?Math.max(2,100*n/peak):0;
    return `<button data-action="hw-bar" data-index="${i}" title="${esc(tip)}" aria-label="${esc(tip)}">
       <span style="height:${barHeight}%"><i style="height:${n?100*urgent[i]/n:0}%"></i></span></button>`;
  }).join('');
  const ranges=[1,24,...(s.days>1?[24*s.days]:[])];
  const controls=`<div class="segment">${ranges.map(h=>`<button data-action="hw-range" data-hours="${h}" class="${h===hwHours?'selected':''}" aria-pressed="${h===hwHours}">${hwRange(h)}</button>`).join('')}</div>`;
  return `<section class="panel hw-chart">${panelHead('Reports over time',controls,'chart-column')}
      <div class="hw-stats"><div><small>${esc(scope)} · ${hwRange(hwHours)}</small><b>${hwNumber(count)}</b></div>
      <div><small>Last 15 minutes</small><b class="${recent?'gold':''}">${hwNumber(recent)}</b></div>
      <div><small>Most in ${interval}</small><b>${hwNumber(peak)}</b></div></div>
      <div class="hw-graph">${bars}</div>
      <div class="hw-axis">${[0,.25,.5,.75,1].map(v=>`<span>${esc(tick(start+hwHours*3600000*v))}</span>`).join('')}</div>
      <div class="chartfoot"><span class="hw-key"><i class="dot rose"></i> Serious</span><span class="hw-key"><i class="dot gold"></i> Review</span><span class="end">Select a bar for details</span></div>
    </section>`;
}
function hwEvents(s,items,scope){
  return `<section class="panel hw-events">${panelHead('What happened',`<span class="muted small">${esc(scope)} · ${hwRange(hwHours)}</span>`,'history')}
   ${items.length?items.map(({g,p},i)=>{
     const d=hwDrive(s,g),label=g.volume||g.target;
     return `<button class="hw-issue" data-action="hw-event" data-index="${i}">
       <span class="${g.severe?'rose':'gold'}">${icon(g.severe?'triangle-alert':'circle-alert')}</span>
       <span><b>${esc(hwExplain(g)[0])}</b><small>${esc([label,d&&g.disk!=null?d.letters.join(' '):'',g.source+' '+g.code].filter(Boolean).join(' · '))}</small></span>
       <span class="hw-count"><b>${hwNumber(p.count)}</b><small>${p.count===1?'report':'reports'}</small></span>
       <span class="hw-when">${esc(stamp(p.last))}<small>Last reported</small></span>${icon('chevron-right')}</button>`;
   }).join(''):empty('No matching reports','Choose all hardware or a longer time range to see more.','hard-drive')}
   <div class="chartfoot">One save can produce many reports. The count cannot tell you how many files were affected.</div></section>`;
}
function renderHardware(){
  const s=currentInfo?.hardware;
  if(!s||view!=='hardware')return;
  if(!s.checkedAt&&!s.unavailable){$('#content').innerHTML='<div class="notice">Reading the Windows System log…</div>';return}
  if(hwHours>s.days*24)hwHours=24;
  const d=s.drives.find(x=>String(x.number)===hwScope);
  if(!d&&hwScope!=='other')hwScope='all';
  const gaps=currentInfo.continuity;
  const key=[s.checkedAt,s.unavailable,gaps?.checkedAt,hwScope,hwHours,hwMark].join('/');
  if(hwShown===key)return;
  hwShown=key;
  const actions=$('#actions');
  const old=actions.querySelector('[data-action=hw-gaps]');
  const label=gaps?.count?gaps.count+(gaps.count===1?' recording gap':' recording gaps'):'Recording history';
  if(old?.textContent!==label){
    old?.remove();
    actions.insertAdjacentHTML('afterbegin',button('hw-gaps',label,'history',gaps?.count?'gold':''));
  }
  const scope=d?hwId(d):hwScope==='other'?'PC & unassigned':'All hardware';
  const warned=[s.unavailable?'Windows System log unavailable. Any results below are from the last successful check. Retrying automatically.':'',
    s.partial?'Some reports were omitted due to collection limits. Totals may be incomplete.':'',
    s.inventoryFailed?'Drive names or letters are unavailable. Events are still shown by source.':''].filter(Boolean);
  const list=document.querySelector('.hw-list'),y=list?.scrollTop??0;
  const active=document.activeElement,restore=$('#content').contains(active)?active.dataset:null;
  hwRows=s.groups.filter(g=>hwScope==='all'||hwScopeOf(s,g)===hwScope)
    .map(g=>({g,p:g.windows.find(w=>w.hours===hwHours)})).filter(x=>x.p?.count);
  $('#content').innerHTML=(warned.length?`<div class="notice caution">${icon('info')}${esc(warned.join(' '))}</div>`:'')+hwHero(s)+
    (s.checkedAt?`<div class="hw-grid"><div class="hw-main">${hwChart(s,hwRows,scope)}${hwEvents(s,hwRows,scope)}</div><div class="hw-main">${hwDevices(s)}${hwMarker(s)}</div></div>
    <div class="hw-foot"><span>${icon('clock')} Log checked ${time(s.checkedAt)} · every 12 seconds</span>
    <span>Windows System log · up to ${hwRange(24*s.days)} · local time</span></div>`:'');
  if($('.hw-list'))$('.hw-list').scrollTop=y;
  if(restore)all('#content button').find(b=>['action','scope','hours','index'].every(k=>restore[k]===b.dataset[k]))?.focus({preventScroll:true});
}
function hwGaps(r){
  const times=r?.latest.map(g=>`<div class="between"><time>${time(g.before)} → ${time(g.after)}</time>
    <b class="gold">${duration((g.after-g.before)/1000)}</b></div>`).join('');
  modal('Recording history · last hour',`<div id="hw-gaps"><h3>${!r?'History unavailable':!r.first||r.first===r.last?'Too few samples to compare':r.count?r.count+(r.count===1?' recording gap':' recording gaps'):'No gaps over 15 seconds between available samples'}</h3>
    <p>Watchtower normally records network totals every two seconds. A gap is a longer interval between saved readings. Windows can still record hardware errors during this time.</p></div>
    ${r?.last?values({'First available':stamp(r.first),'Last available':stamp(r.last)}):''}
    ${times||''}${r?.count>10?'<p>Showing the latest ten gaps.</p>':''}
    <p>Only completed gaps over 15 seconds between samples in the past hour are listed. App restarts, sleep, changes to the clock or problems saving data can all cause gaps. The timing alone cannot identify the cause or confirm any file loss.</p>
    ${link('health','Check current sensor coverage')}`);
}
function hwMarker(s){
  const recent=s.groups.filter(g=>g.windows.at(-1).last>hwMark);
  const last=recent.reduce((t,g)=>Math.max(t,g.windows.at(-1).last),0);
  let note='Mark the time to distinguish new reports from older ones. This does not test any drive.';
  if(hwMark){
    const stale=s.unavailable||s.checkedAt<hwMark;
    note=`All hardware since ${stamp(hwMark)}. `+(s.checkedAt-hwMark>s.days*86400000?'Mark outside available history. Set a new mark.':stale?'Waiting for the next successful check.':
      last?`<b class="${recent.some(g=>g.severe)?'rose':'gold'}">New reports</b> · latest ${stamp(last)}`:
      'No newer events found in available records.');
  }
  return `<section class="panel hw-marker">${panelHead('Watch for changes',button(hwMark?'hw-clear':'hw-mark',hwMark?'Clear mark':'Mark time',hwMark?'x':'clock'))}<p class="inset">${note}</p></section>`;
}
function hwHelp(){
  modal('Protect your files first',`<div id="hw-help" class="hw-steps">
    <h3>1. Stop saving to the affected drive</h3><p>Use Save As for open work and choose a different physical drive. A second folder or partition on the same drive can fail with it.</p>
    <h3>2. Check a separate backup</h3><p>Open a few important files from the backup. If the failing drive holds the only copy and errors continue, it clicks, freezes or disappears, stop using it. Ask a data recovery specialist before trying again.</p>
    <h3>3. Avoid repairs while files are at risk</h3><p>Do not format, initialise, run CHKDSK, start a full scan or benchmark the drive while you need to recover data.</p>
    <h3>4. Once the files are safe</h3><p>For a USB drive, close files and safely eject before disconnecting. Check the supplied power adapter, try a direct USB port, then a known good data cable. Change one thing at a time and watch for new reports. If they return, contact the manufacturer about service or replacement.</p>
    <h3>For other hardware errors or shutdowns</h3><p>Select an event to see what Windows reported. Note the time, check for a crash or power interruption and seek support if a serious fault appears or the issue repeats.</p></div>
    <div class="notice">${icon('info')}Check again reads existing Windows reports. It cannot predict a failure or verify your backup.</div>`);
}
function hwDetails(s,index,rows=hwRows){
  const item=rows[index];if(!item)return;
  const {g,p}=item,[title,body,advice]=hwExplain(g),d=hwDrive(s,g);
  modal(title,`<div class="hw-steps"><h3>What this means</h3><p>${esc(body)}</p>
   <h3>What to do</h3><p>${esc(advice)}</p></div>
   ${values({'Windows event':g.source+' · '+g.code,'Reported for':g.target,'Current match':d?[hwId(d),d.model,hwMeta(d)].join(' · '):null,
      'Device details':d?.status,'Selected range':hwRange(hwHours),'Reports':hwNumber(p.count),'First in range':stamp(p.first),'Last in range':stamp(p.last),'Last 15 min':hwNumber(g.recent)})}
   <p>To see the original report, open Event Viewer → Windows Logs → System. Match the time, source and event number. Disk numbers can change after reconnecting.</p>
   ${g.storage?button('hw-help','How to protect my files','book-open'):''}`);
}
function hwInterval(s,index){
  hwSelection={s,rows:hwRows};
  const n=hwHours===1?30:hwHours===24?24:hwHours/6,step=hwHours*3600000/n;
  const start=s.checkedAt-hwHours*3600000+index*step;
  const rows=hwRows.map(({g,p},i)=>({g,count:p.bins[index],i})).filter(x=>x.count);
  modal('Reports in this interval',`<p>${esc(stamp(start))} – ${esc(stamp(start+step))} · local time</p>
    ${rows.map(({g,count,i})=>`<button class="feeditem" data-action="hw-selection" data-index="${i}">
     <div><b>${esc(hwExplain(g)[0])}</b><small>${esc(g.target)} · ${esc(g.source)} ${g.code}</small></div><b>${hwNumber(count)}</b>${icon('chevron-right')}</button>`).join('')||'<p>No matching reports in this interval.</p>'}
    <p>Select a report for its explanation and totals in the full ${hwRange(hwHours)} view.</p>`);
}
async function hardwareAction(name,b){
  const s=currentInfo.hardware;
  if(view!=='hardware'||!s)return;
  switch(name){
    case 'hw-help':hwHelp();break;
    case 'hw-gaps':hwGaps(currentInfo.continuity);break;
    case 'hw-copy':toast(await call('copyHardware'));break;
    case 'hw-refresh':toast(await call('checkHardware'));if(paused){paused=false;pauseIcon()}setTimeout(()=>refresh(true),600);break;
    case 'hw-drive':hwScope=b.dataset.scope;renderHardware();break;
    case 'hw-range':hwHours=+b.dataset.hours;renderHardware();break;
    case 'hw-event':hwDetails(s,+b.dataset.index);break;
    case 'hw-selection':if(hwSelection)hwDetails(hwSelection.s,+b.dataset.index,hwSelection.rows);break;
    case 'hw-mark':hwMark=Date.now();renderHardware();break;
    case 'hw-clear':hwMark=0;renderHardware();break;
    case 'hw-bar':hwInterval(s,+b.dataset.index);break;
  }
}
