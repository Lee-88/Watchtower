'use strict';
// Wait only while this specific dialog is open. A timer can never approve a deletion.
function savedActive(g){
  return ckGuide===g&&view==='cookies'&&$('#detail').open&&$('#ck-saved');
}
function savedCopy(t){
  return {...t,live:false,key:t.row.savedKey,store:t.watchStore,label:t.row.savedLabel,revision:t.row.savedRevision};
}
function savedRequest(t){return {store:t.store,key:t.key,revision:t.revision||''}}
async function savedBegin(t){
  const g=ckGuide={target:t,matches:[],busy:false};
  const app=t.label.split(' · ')[0];
  modal('Remove cookie',ckSummary(t)+'<div id="ck-saved" class="stack"><p>Checking '+esc(app)+'…</p></div>'+
    '<div class="row">'+button('close','Cancel','x')+'</div>');
  async function check(){
    if(!savedActive(g)||g.busy)return;
    try{
      const plan=await call('cookiePlan',savedRequest(t));
      if(!savedActive(g)||g.busy)return;
      const box=$('#ck-saved');
      if(plan.absent){
        box.innerHTML='<p>This cookie is no longer in the saved list. Nothing was deleted.</p>';return;
      }
      const signature=JSON.stringify(plan);
      if(g.signature!==signature){
        g.signature=signature;g.matches=plan.matches;
        const live=plan.running&&plan.matches.length;
        if(!plan.running){
          box.innerHTML=`<h3 class="mint">${esc(app)} is closed</h3>
          <p>Watchtower can now remove this one saved record. Keep the browser closed until you see the result.</p>
          ${button('ck-saved-now','Remove saved cookie','trash-2','ck-delete')}`;
        }else{
          const choices=live?`<h3 class="mint">Available in your browser</h3>
          <p>Check the profile code before confirming.</p>
          ${plan.matches.map((m,i)=>`<button class="btn ck-delete" data-action="ck-confirm" data-index="${i}">Remove in ${esc(m.label)}</button>`).join('')}`:'';
          box.innerHTML=choices+`<div class="ck-step">
            <h3>${live?'Or close ':'Close '}${esc(app)} to remove the saved cookie</h3>
            <p>Save any work, then quit ${esc(app)} using its menu → Exit. Leave this window open. Watchtower will detect when the browser has finished closing.</p>
            <b class="gold">Waiting for ${esc(app)} to close…</b>
            <small>If the browser stays open in the background, check its tray icon. Watchtower will never force it to close.</small>
          </div>`;
        }
        box.insertAdjacentHTML('beforeend','<small>No add-on is required for saved cookies. Removing a cookie may sign you out or reset a privacy choice.</small>');
      }
      setTimeout(check,1600);
    }catch(e){if(savedActive(g))$('#ck-saved').innerHTML='<p class="gold">'+esc(e.message)+'</p>'}
  }
  await check();
}
async function savedConfirm(g){
  if(!savedActive(g)||g.busy)return;
  g.busy=true;
  let result;
  try{result=await call('cookieSavedRemove',savedRequest(g.target))}
  catch(e){result=e.message}
  if(!savedActive(g))return;
  const removed=result==='Saved cookie removed.';
  const gone=result==='The cookie was already absent.';
  const cancel=result==='Removal cancelled.';
  modal(removed?'Cookie removed':gone?'Cookie already gone':cancel?'Cancelled':'Removal not confirmed',
    ckSummary(g.target)+`<p>${esc(result)}</p>${removed?'<p class="mint">Watchtower verified that the record is gone. You can reopen the browser.</p>':''}
    <div class="row">${button('close','Done','check','primary')}</div>`);
  await refreshCookies(true);
}
