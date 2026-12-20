'use strict';
// Browser API objects contain values. Only this projection ever leaves the browser.
const ff=typeof browser!=='undefined' && !!browser.runtime.getBrowserInfo;
const api=ff?browser:chrome;
const family=ff?'Firefox':/Edg\//.test(navigator.userAgent)?'Edge':navigator.brave?'Brave':/OPR\//.test(navigator.userAgent)?'Opera':'Chromium';
const regular=c=>ff?/^firefox-(default|container-[0-9]+)$/.test(c.storeId):c.storeId==='0';
function project(c){
  return {domain:c.domain,name:c.name,scope:c.path,storeId:c.storeId,partitionKey:c.partitionKey,firstPartyDomain:c.firstPartyDomain,
    secure:c.secure,httpOnly:c.httpOnly,sameSite:({no_restriction:'None',lax:'Lax',strict:'Strict'})[c.sameSite]||'Default',
    expires:c.session?0:Math.round((c.expirationDate||0)*1000)};
}
async function keyOf(x){
  const input=JSON.stringify([x.storeId,x.domain,x.name,x.scope,x.partitionKey?.topLevelSite,x.partitionKey?.hasCrossSiteAncestor,x.firstPartyDomain]);
  const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(input));
  return [...new Uint8Array(bytes)].map(b=>b.toString(16).padStart(2,'0')).join('');
}
function metadata(x,key){
  return {key,domain:x.domain,name:x.name,created:0,expires:x.expires,secure:x.secure,httpOnly:x.httpOnly,sameSite:x.sameSite,
    partition:[x.partitionKey?.topLevelSite,x.firstPartyDomain, x.storeId.includes('container')?x.storeId:''].filter(Boolean).join(' · ')};
}
let channel,profile,scope=new Map(),chain=Promise.resolve();
function badge(text){api.action.setBadgeText({text});api.action.setTitle({title:'Watchtower · '+(profile||'').slice(0,6)+' · '+text});}
function queue(fn){
  const port=channel;
  chain=chain.then(async()=>{if(port&&port===channel)await fn(port)}).catch(()=>{
    if(port===channel && port){channel=null;port.disconnect();badge('!');}
  });
}
function query(storeId){
  return ff?{storeId,firstPartyDomain:null,partitionKey:{}}:{storeId};
}
async function baseline(port){
  const entries=[];
  const stores=ff?await api.cookies.getAllCookieStores():[{id:'0'}];
  if(ff&&!stores.some(s=>s.id==='firefox-default'))stores.push({id:'firefox-default'});
  for(const {id} of stores){
    if(!regular({storeId:id}))continue;
    const cookies=await api.cookies.getAll(query(id));
    for(const c of cookies)if(regular(c))entries.push(project(c));
  }
  if(entries.length>20000)throw Error('Profile too large');
  const rows=[];scope.clear();
  for(let i=0;i<entries.length;i+=200){
    await Promise.all(entries.slice(i,i+200).map(async x=>{
      const key=await keyOf(x);scope.set(key,x);rows.push(metadata(x,key));
    }));
  }
  port.postMessage({profile,browser:family,rows});badge('ON');
}
async function removeOne(key,deadline){
  const x=scope.get(key);
  if(!x||!regular(x)||!/^\.?[a-z0-9.-]+$/i.test(x.domain)||!/^\/[^?#\\\s]*$/.test(x.scope))return false;
  const host=x.domain.replace(/^\./,'');
  const url='https://'+host+x.scope;
  const u=new URL(url);
  if(u.hostname!==host||u.pathname!==x.scope)return false;
  const target={url,name:x.name,storeId:x.storeId};
  if(x.partitionKey)target.partitionKey=x.partitionKey;
  if(ff)target.firstPartyDomain=x.firstPartyDomain||'';
  // Never let the API choose between ambiguous domain or path variants.
  const matches=await api.cookies.getAll(target);
  if(matches.length!==1||JSON.stringify(project(matches[0]))!==JSON.stringify(x))return false;
  const actual=await api.cookies.get(target);
  if(!actual||await keyOf(project(actual))!==key)return false;
  if(!Number.isFinite(deadline)||Date.now()>deadline)return false;
  const result=await api.cookies.remove(target);
  return !!result && !(await api.cookies.get(target));
}
async function connect(){
  if(channel)return;
  profile=(await api.storage.local.get('profile')).profile||crypto.randomUUID();
  await api.storage.local.set({profile});
  if(channel)return;
  const port=api.runtime.connectNative('com.watchtower.cookies');channel=port;
  port.onDisconnect.addListener(()=>{void api.runtime.lastError;if(channel===port){channel=null;scope.clear();badge('OFF')}});
  port.onMessage.addListener(msg=>queue(async active=>{
    let ok=false;
    try{ok=await removeOne(msg.remove,msg.deadline)}catch{}
    active.postMessage({profile,browser:family,result:ok?'ok':'failed'});
    if(!msg.more)await baseline(active);
  }));
  queue(baseline);
}
api.cookies.onChanged.addListener(({cookie,removed,cause})=>{
  if(!regular(cookie)||!channel||cause==='overwrite'&&removed)return;
  const x=project(cookie);
  queue(async port=>{
    const key=await keyOf(x);
    if(removed)scope.delete(key);else scope.set(key,x);
    port.postMessage({profile,browser:family,change:metadata(x,key),removed});
  });
});
api.action.onClicked.addListener(()=>{if(channel)queue(baseline);else connect()});
api.alarms.onAlarm.addListener(a=>{if(a.name==='watchtower'&&!channel)connect()});
api.alarms.create('watchtower',{periodInMinutes:2});
connect();
