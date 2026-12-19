'use strict';
// A subscription, an audit setting and an observed event answer different questions.
const policyNames={logon:'Sign-ins',share:'Network shares',detailedShare:'Individual share checks',file:'File system'};
const auditEvents={4624:'Sign-in',4625:'Failed sign-in',5140:'Network share',5145:'Share permission check',4663:'Object access'};
const flagText=v=>['Off','Success only','Failure only','Success and failure'][v]||'Unavailable';

function showAuditStatus(page,sensors,reading,companion){
  const required=page==='remote'?['Windows Security','Remote sessions']:['Windows Security','File access audit','Folder changes'];
  const broken=sensors.find(h=>[...required,'Windows events','Earlier recorder','Event queue','Local history'].includes(h.name)&&
      ['limited','error','off'].includes(h.state));
  if(broken)return showNote(broken.name+' · '+broken.detail,'health','Sensor health');
  const waiting=required.some(key=>!sensors.some(h=>h.name===key));
  if(waiting&&(!companion||page==='remote'))
    return showNote('Connecting to the Windows event logs…','health','Sensor health',false);
  const missing=page==='remote'?reading?.remoteGap:
    [0,2].includes(reading?.file)?'Windows is not recording successful file access. Folder change notifications are separate.':'';
  if(missing)return showNote(missing,'health','Coverage');
  if(reading?.source==='error')return showNote('Windows could not complete the audit settings check. See Sensor health for details.','health','Sensor health');
  showNote('');
}
function policySummary(p){
  if(!p||p.source==='pending')return 'Checking what this session can read…';
  if(p.source==='error')return 'Windows could not return one or more audit settings. Try the check again.';
  if(p.source==='restricted')return 'Windows requires separate permission to read these settings. You can check once without changing them.';
  const label=p.source==='snapshot'?'One-time administrator check':'Windows policy reading';
  return label+' at '+stamp(p.checkedAt)+(p.source==='snapshot'?'. Kept in memory for up to 15 minutes.':'.');
}
function policyCard(p){
  const gap=p?.remoteGap;
  return '<section class="panel">'+panelHead('Windows audit settings',button('audit-details','Check coverage','activity'),'sliders-horizontal')+
    '<div class="inset"><p>'+esc(policySummary(p))+'</p>'+(gap?'<p class="gold">'+esc(gap)+'</p>':'')+
    '<p>Windows sends events to the active feeds above. File reads also need a matching auditing entry on the file or folder.</p></div></section>';
}
function auditPanel(data){
  const {reading:p,report,feeds,companion}=data;
  const streams=['Windows Security','Remote sessions'].map(name=>{
    const h=feeds?.find(x=>x.name===name);
    const label=h?.state==='ok'?(companion?'Listening':'Active'):h?cap(h.state):'Connecting';
    return '<div class="audit-line"><b>'+name+'</b>'+badge(h?.state||'off',label)+'</div>'+
      (h&&h.state!=='ok'?'<p>'+esc(h.detail)+'</p>':'');
  }).join('');
  const policy=Object.entries(policyNames).map(([key,name])=>{
    const value=p[key], known=value!=null;
    const met=key==='file'?(value&1):key==='detailedShare'?(value&2):value===3;
    return '<div class="audit-line"><span>'+esc(name)+'</span>'+
      (known?badge(met?'mint':'limited',flagText(value)):'<small>Not read</small>')+'</div>';
  }).join('');
  const changes=report.changes.map(c=>'<div class="audit-line"><div><b>'+esc(policyNames[c.key])+
    '</b><p>'+esc(c.detail)+'</p></div><small>'+stamp(c.at)+'</small></div>').join('');
  const samples=report.observations.map(o=>'<div class="audit-line"><span>'+esc(auditEvents[o.eventId])+
    ' · '+esc(o.eventId)+'</span><small>'+stamp(o.at)+'</small></div>').join('');
  const check=['restricted','error','snapshot'].includes(p.source)?
    '<div class="audit-verify">'+button('audit-verify','Verify settings once','shield-check')+
    '<p>Optional · Requires Windows approval. Reads four settings without enabling or disabling anything.</p></div>':'';
  const failure=report.state!=='ok'?'<p class="gold">'+esc(report.detail)+'</p>':'';
  return '<div id="audit-panel" class="stack">'+
    '<section><div class="audit-head"><h3>Event feeds</h3><small>'+stamp(report.checkedAt)+'</small></div>'+streams+
    (companion?'<p>This window checks the two log subscriptions. Your earlier version records the journal and sends alerts.</p>':
      '<p>These are the Windows logs Watchtower uses to record remote activity.</p>')+'</section>'+
    '<section><h3>Windows audit settings</h3><p>'+esc(policySummary(p))+'</p>'+
    (p.source==='restricted'&&Object.keys(policyNames).every(k=>p[k]==null)?'':policy)+
    (p.remoteGap?'<p class="gold">'+esc(p.remoteGap)+'</p>':'')+check+'</section>'+failure+
    '<section><h3>Latest changes · 24 hours</h3><p>Windows event 4719 shows what changed at that time. Settings may have changed again.</p>'+
    (changes||'<p>No matching changes found in the available records.</p>')+'</section>'+
    '<section><h3>Latest event samples · 6 hours</h3><p>These examples from Windows include local sign-ins and objects outside your watched folders. They do not establish remote access.</p>'+
    (samples||'<p>No matching samples found in the available records.</p>')+'</section>'+
    '<p>To check an individual file read, open a test file in a monitored folder with a matching Windows auditing entry and look for event 4663 in File activity.</p>'+
    '<div class="row">'+button('audit-details','Refresh','refresh-cw')+link('health','Sensor health')+'</div></div>';
}
async function checkAudit(admin){
  const title='Monitoring coverage';
  modal(title,'<p id="audit-loading">'+(admin?'Waiting for Windows approval…':'Checking Windows event feeds and recent activity…')+'</p>');
  const marker=$('#audit-loading');
  try{
    const data=await call(admin?'verifyPolicy':'auditDetails');
    if(!paused)refresh();
    if(marker.isConnected&&$('#detail').open)modal(title,auditPanel(data));
  }catch(e){
    if(marker.isConnected&&$('#detail').open)
      modal(title,'<p>'+esc(e.message)+'</p><div class="row">'+button('audit-details','Back to coverage','activity')+'</div>');
  }
}