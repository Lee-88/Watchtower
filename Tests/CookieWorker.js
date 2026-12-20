// Uses only mock browser APIs. Run with node Tests/CookieWorker.js.
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const crypto=require('node:crypto').webcrypto;
async function run(ff){
  let list,click,change,request,deletes=0;
  const messages=[];
  const base={value:'secret',name:'abc',domain:'.example.test',path:'/private',storeId:ff?'firefox-default':'0',httpOnly:true,secure:true,session:true,sameSite:'strict'};
  list=[base,{...base,storeId:ff?'firefox-private':'1'}];
  const mock={
    action:{setBadgeText(){},setTitle(){},onClicked:{addListener:f=>click=f}},
    runtime:{getBrowserInfo:ff,connectNative(){return {postMessage:o=>messages.push(o),onDisconnect:{addListener(){}},onMessage:{addListener:f=>request=f}}}},
    storage:{local:{get:async()=>({}),set:async()=>{}}},
    cookies:{onChanged:{addListener:f=>change=f},getAllCookieStores:async()=>[{id:base.storeId}],getAll:async q=>q.url?list.filter(c=>c.storeId===q.storeId):list,get:async()=>list[0],remove:async()=>{deletes++;list=[];return {}}},
    alarms:{create(){},onAlarm:{addListener(){}}}
  };
  const ctx=vm.createContext({[ff?'browser':'chrome']:mock,navigator:{userAgent:'test'},crypto,TextEncoder,URL});
  vm.runInContext(fs.readFileSync('BrowserLink/worker.js','utf8'),ctx);
  await new Promise(r=>setTimeout(r,30));
  const wait=()=>vm.runInContext('chain',ctx);
  await wait();
  assert.equal(messages[0].rows.length,1);
  const remove=messages[0].rows[0].key;
  change({cookie:base,removed:false});await wait();
  assert.equal(messages[1].change.key,remove);
  assert.doesNotMatch(JSON.stringify(messages),/secret|private/);
  list=[base,{...base,path:'/'}];
  request({remove,deadline:Date.now()+5000});await wait();assert.equal(deletes,0);
  const count=messages.length;
  request({remove,more:true,deadline:Date.now()+5000});await wait();
  assert.equal(messages.length,count+1);assert.equal(messages.at(-1).result,'failed');
  list=[base];
  request({remove,deadline:Date.now()+5000});await wait();assert.equal(deletes,1);
  assert.equal(messages.at(-2).result,'ok');
  console.log(ff?'Firefox':'Chromium','worker tests passed');
}
run(true).then(()=>run(false)).catch(e=>{console.error(e);process.exitCode=1});
