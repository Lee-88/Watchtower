'use strict';
// Each chapter is ordinary GitHub Markdown. Render only the small set of blocks used here.
// Raw HTML, remote resources and links to arbitrary scripts or files are never evaluated.
const $=s=>document.querySelector(s), all=s=>[...document.querySelectorAll(s)];
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const {chapters,version}=guideData,keys=['README',...Object.keys(titles)];
const label=id=>titles[id]?.[1]||'Documentation';
const pad=n=>String(n+1).padStart(2,'0');
const inline=s=>esc(s).replace(/`([^`]+)`/g,'<code>$1</code>').replace(/\*\*([^*]+)\*\*/g,'<strong>$1</strong>')
  .replace(/\[([^\]]+)\]\((\w+)\.md\)/g,(m,t,k)=>keys.includes(k)?`<button class="ref" data-go="${k}">${t}</button>`:t);
function paragraph(block){
  const lines=block.split('\n');
  if(/^(?:- |\d+\. )/.test(block)){
    const type=block.startsWith('- ')?'ul':'ol';
    return `<${type}>${lines.map(x=>'<li>'+inline(x.replace(/^(?:- |\d+\. )/,''))+'</li>').join('')}</${type}>`;
  }
  if(block.startsWith('> ')){
    const warn=block.startsWith('> **Caution');
    return `<div class="notice ${warn?'caution':''}">${icon(warn?'triangle-alert':'info')}<span>${inline(block.slice(2))}</span></div>`;
  }
  return '<p>'+inline(block)+'</p>';
}
const blocks=s=>s.trim().split(/\n\n+/).filter(Boolean).map(paragraph).join('');
function parse(id){
  const source=chapters[id].replace(/\r/g,'').trim();
  const related=[...source.split('\n').at(-1).matchAll(/\]\((\w+)\.md\)/g)]
    .map(m=>m[1]).filter(k=>Object.hasOwn(titles,k));
  const [intro,...parts]=source.replace(/\n+\[Documentation\]\(README\.md\).*$/,'').split(/^## /m);
  const [heading,...description]=intro.split('\n');
  const sections=parts.map((part,i)=>{
    const [title,...rest]=part.split('\n');
    const [lead,...more]=rest.join('\n').trim().split(/^### /m);
    const subs=more.map((sub,j)=>{
      const [name,...body]=sub.split('\n');
      return {key:id+'-'+i+'-'+j,title:name,raw:body.join('\n')};
    });
    return {key:id+'-'+i,title,raw:lead,subs};
  });
  return {id,heading:heading.slice(2),intro:description.join(' ').trim(),sections,related};
}
const book=Object.fromEntries(keys.map(id=>[id,parse(id)]));
const main=$('main'),manual=$('#manual'),results=$('#results'),find=$('#find'),past=[];
let page='',active='',searchOrigin=null,scheduled=false;
const widths=matchMedia('(max-width:1040px)');
function topBar(id){
  $('#where').innerHTML=id==='README'?'':icon('chevron-right')+'<span>'+esc(id?label(id):'Search')+'</span>';
  $('#back').disabled=!past.length&&!find.value;
  for(const b of all('nav button')){
    const current=(b.dataset.go||'README')===id;
    b.classList.toggle('active',current);
    if(current)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current');
  }
  if(id==='README')$('nav').scrollTop=0;
  else $('nav .active')?.scrollIntoView({block:'nearest'});
}
function contents(){
  const shortcuts=[['controls','Set up your monitor','Recording, storage and notifications'],
    ['alerts','Investigate an alert','Evidence, severity and next steps'],
    ['cookies','Review tracking cookies','Privacy choices and returning cookies']];
  const hints=Object.fromEntries([...chapters.README.matchAll(/\]\((\w+)\.md\) · ([^\r\n]+)/g)].map(m=>[m[1],m[2]]));
  const groups=[...new Set(Object.values(titles).map(t=>t[0]))];
  return `<section id="README" class="directory" tabindex="-1">
    <div class="heading"><div><h1>${esc(book.README.heading)}</h1><p id="desc">${esc(book.README.intro)}</p></div>
    <button class="btn" data-go="overview">${icon('book-open')}Start reading</button></div>
    <div class="shortcut">${shortcuts.map(([id,title,desc])=>`<button class="panel" data-go="${id}"><span class="glyph">${icon(titles[id][2])}</span><span><b>${title}</b><small>${desc}</small></span>${icon('chevron-right')}</button>`).join('')}</div>
    <div class="topics">${groups.map(group=>{
      const topics=Object.entries(titles).filter(([,t])=>t[0]===group);
      return `<section class="panel"><div class="panelhead"><h2>${group}</h2><span class="counter">${topics.length} chapters</span></div>${topics.map(([id,[,name,ico]])=>`<button data-go="${id}">${icon(ico)}<span><b>${name}</b><small>${esc(hints[id]||book[id].sections[0].title)}</small></span>${icon('chevron-right')}</button>`).join('')}</section>`;
    }).join('')}</div></section>`;
}
function chapter({id,heading,intro,sections,related}){
  return `<article class="chapter" id="${id}" tabindex="-1">
    <div class="chapter-head"><span class="eyebrow">${titles[id][0]} &nbsp; / &nbsp; ${pad(keys.indexOf(id)-1)}</span>
    <h2>${esc(heading)}</h2><p>${inline(intro)}</p></div>
    ${sections.map(({key,title,raw,subs},i)=>`<section class="part" id="${key}" tabindex="-1">
      <h3><span>${pad(i)}</span>${esc(title)}</h3>${blocks(raw)}
      ${subs.map(sub=>`<section class="sub" id="${sub.key}" tabindex="-1"><h4>${inline(sub.title)}</h4>${blocks(sub.raw)}</section>`).join('')}
    </section>`).join('')}
    <footer><span class="eyebrow">See also</span>${related.map(key=>`<button class="link" data-go="${key}">${label(key)}${icon('chevron-right')}</button>`).join('')}
    <button class="link end" data-go="README">Back to top ${icon('arrow-up')}</button></footer>
  </article>`;
}
function outline(id){
  const mark=(item,level)=>`<button class="mark ${level}" data-target="${item.key}"><span>${esc(item.title)}</span></button>`;
  $('#outline').innerHTML=`<div class="panelhead"><h2>${icon(titles[id][2])}${label(id)}</h2></div>
    <div class="markers">${book[id].sections.map(s=>mark(s,'major')+s.subs.map(k=>mark(k,'minor')).join('')).join('')}</div>
    <button class="link" data-go="README">${icon('arrow-up')}Chapter index</button>`;
}
const at=key=>document.getElementById(key);
let anchored=null,position=null;
function restorePosition(point){
  if(!point)return;
  main.scrollTop+=at(point.key).getBoundingClientRect().top-main.getBoundingClientRect().top-point.delta;
}
function follow(){
  scheduled=false;
  if(manual.hidden)return;
  const width=main.clientWidth,height=main.clientHeight,top=main.getBoundingClientRect().top;
  if(position&&(position.width!==width||position.height!==height))restorePosition(position);
  const y=top+48;
  const id=keys.findLast(k=>at(k).getBoundingClientRect().top<=y)||'README';
  if(page!==id){
    page=id;active='';topBar(id);
    outline(id==='README'?'overview':id);
  }
  if(page==='README'){position=null;return}
  const links=all('.mark');
  const bottom=main.scrollTop+main.clientHeight>=main.scrollHeight-1;
  if(!bottom)anchored=null;
  const hit=bottom?(links.find(b=>b.dataset.target===anchored)||links.at(-1)):
    links.findLast(b=>at(b.dataset.target).getBoundingClientRect().top<=y)||links[0];
  const key=hit&&at(hit.dataset.target).getBoundingClientRect().top<=y?hit.dataset.target:id;
  position={key,delta:at(key).getBoundingClientRect().top-top,width,height};
  if(!hit||active===hit.dataset.target)return;
  active=hit.dataset.target;
  $('.mark[aria-current]')?.removeAttribute('aria-current');
  hit.setAttribute('aria-current','location');
  const box=$('.markers'),r=hit.getBoundingClientRect(),bounds=box.getBoundingClientRect();
  if(r.bottom>bounds.bottom||r.top<bounds.top)box.scrollTop+=r.top-bounds.top-box.clientHeight/3;
}
function remember(){
  return {query:find.value,top:main.scrollTop,position,origin:searchOrigin,anchored};
}
function push(){
  past.push(remember());if(past.length>60)past.shift();
  $('#back').disabled=false;
}
function read(){
  results.hidden=true;manual.hidden=false;find.value='';searchOrigin=null;position=null;
}
function openChapter(key){
  const target=at(key);
  if(!target||!manual.contains(target))return;
  if(page||find.value)push();
  read();
  if(widths.matches)document.body.classList.add('collapsed');
  main.scrollTop=key==='README'?0:main.scrollTop+target.getBoundingClientRect().top-main.getBoundingClientRect().top-20;
  anchored=key;target.focus({preventScroll:true});follow();
}
function search(){
  const terms=find.value.trim().toLowerCase().split(/\s+/);
  const matches=s=>terms.every(t=>s.toLowerCase().includes(t));
  const hits=[];
  manual.hidden=true;results.hidden=false;page='';topBar(null);
  for(const id of keys.slice(1)){
    const {heading,intro,sections}=book[id];
    for(const {key,title,raw} of [{key:id,title:heading,raw:intro},...sections.flatMap(s=>[s,...s.subs])]){
      const plain=raw.replace(/[*`#>]/g,'').replace(/\[([^\]]+)\]\(\w+\.md\)/g,'$1').replace(/\s+/g,' ').trim();
      if(!matches(heading+' '+title+' '+plain))continue;
      const rank=matches(title)?0:matches(plain)?1:2;
      const start=Math.max(0,plain.toLowerCase().indexOf(terms.at(-1))-45);
      const excerpt=(start?'…':'')+plain.slice(start,start+145)+(plain.length>start+145?'…':'');
      hits.push({rank,html:`<button class="result" data-go="${id}" data-target="${key}">${icon(titles[id][2])}<span><span class="label">${label(id)}</span><b>${esc(title)}</b><small>${esc(excerpt)}</small></span>${icon('chevron-right')}</button>`});
    }
  }
  results.innerHTML=`<div class="heading"><h1>${hits.length} search result${hits.length===1?'':'s'}</h1><button class="btn" id="clear">Clear search</button></div><section class="panel">${hits.sort((a,b)=>a.rank-b.rank).map(x=>x.html).join('')||'<div class="empty">Try a shorter phrase such as “keyboard”, “locked” or “drive”.</div>'}</section>`;
  main.scrollTop=0;
}
function restore(s){
  if(!s)return;
  if(s.query){find.value=s.query;searchOrigin=s.origin;search()}
  else read();
  main.scrollTop=s.top;anchored=s.anchored;if(!s.query)restorePosition(s.position);follow();
  $('#back').disabled=!past.length&&!find.value;
}
function back(){
  if(find.value)restore(searchOrigin);
  else if(past.length)restore(past.pop());
}
renderMenu(true);
$('#edition').innerHTML=icon('book-open')+`<div>Documentation<small>Watchtower ${esc(version)} · Offline</small></div>`;
$('#sidebar').innerHTML=icon('panel-left');$('#back').innerHTML=icon('chevron-left');
$('.lookup').insertAdjacentHTML('afterbegin',icon('search'));
$('#sidebar').onclick=()=>document.body.classList.toggle('collapsed');
$('#back').onclick=back;
manual.innerHTML=contents()+`<div class="reading"><div class="panel" id="outline" role="navigation" aria-label="Section links"></div><div class="pages">${keys.slice(1).map(id=>chapter(book[id])).join('')}</div></div>`;
function update(){
  if(!scheduled){requestAnimationFrame(follow);scheduled=true}
}
main.addEventListener('scroll',update,{passive:true});
window.addEventListener('resize',update);
widths.addEventListener('change',()=>document.body.classList.toggle('collapsed',widths.matches));
find.oninput=()=>{
  if(!find.value){restore(searchOrigin);return}
  if(!searchOrigin)searchOrigin={query:'',top:main.scrollTop,position,anchored};
  search();
};
document.addEventListener('click',e=>{
  const b=e.target.closest('button');if(!b)return;
  if(b.dataset.target||b.dataset.go||b.dataset.action==='documentation')openChapter(b.dataset.target||b.dataset.go||'README');
  if(b.id==='clear')back();
});
window.addEventListener('keydown',e=>{
  if(e.ctrlKey&&['k','f'].includes(e.key.toLowerCase())){e.preventDefault();find.focus();find.select()}
  if(e.key==='Enter'&&e.target===find){e.preventDefault();$('.result')?.click()}
  if((e.altKey&&e.key==='ArrowLeft')||e.key==='BrowserBack'||(e.key==='Escape'&&find.value)){e.preventDefault();if(!e.repeat)back()}
});
window.addEventListener('mouseup',e=>{if(e.button===3){e.preventDefault();back()}});
openChapter(guideData.topic);