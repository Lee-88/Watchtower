'use strict';
const icon=(name)=>`<svg class="ico" viewBox="0 0 24 24" aria-hidden="true">${icons[name]||icons.activity}</svg>`;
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
function renderMenu(guide=false){
  document.querySelector('.wordmark').innerHTML=`
    <svg width="33" height="36" viewBox="0 0 36 39" fill="none" aria-hidden="true">
      <path d="M18 2 33 8v11c0 8-8 14-15 18C11 33 3 27 3 19V8z" fill="#122e32" stroke="#4ee1b1" stroke-width="2.4" stroke-linejoin="round"/>
      <path d="m8 17 10-7 10 7-10 7z" stroke="#4ee1b1" stroke-width="2.3" stroke-linejoin="round"/>
      <circle cx="18" cy="17" r="3" fill="#4ee1b1"/>
    </svg>Watchtower
  `;
  let section='',s='';
  for(const [id,[group,label,ico]] of Object.entries(titles)){
    if(group!==section){s+=`<div class="label">${group}</div>`;section=group}
    s+=`<button data-go="${id}">${icon(ico)}${label}${!guide&&id==='alerts'?'<span class="badge">0</span>':''}</button>`;
  }
  document.querySelector('#menu').innerHTML=s+`<button data-action="documentation" title="Documentation (F1)">${icon('book-open')}Documentation</button>`;
}
