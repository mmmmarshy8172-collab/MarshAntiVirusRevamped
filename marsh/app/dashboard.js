
const $=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)];
const IC={
layout:'<rect x="3" y="3" width="18" height="18" rx="2"/><line x1="3" y1="9" x2="21" y2="9"/><line x1="9" y1="21" x2="9" y2="9"/>',
shield:'<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
search:'<circle cx="11" cy="11" r="8"/><path d="M21 21l-4.35-4.35"/>',
zap:'<path d="M13 2L3 14h9l-1 8 10-12h-9l1-8z"/>',
grid:'<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/>',
archive:'<polyline points="21 8 21 21 3 21 3 8"/><rect x="1" y="3" width="22" height="5"/><line x1="10" y1="12" x2="14" y2="12"/>',
tool:'<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/>',
globe:'<circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
lock:'<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
mail:'<path d="M4 4h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z"/><polyline points="22,6 12,13 2,6"/>',
plug:'<path d="M12 22v-5"/><path d="M9 7V2"/><path d="M15 7V2"/><path d="M6 13V8h12v5a6 6 0 0 1-12 0z"/>',
cpu:'<rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/>',
camera:'<path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"/><circle cx="12" cy="13" r="4"/>',
ban:'<circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/>',
trash:'<polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/>',
key:'<path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.78 7.78 5.5 5.5 0 0 1 7.78-7.78zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>',
wifi:'<path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/>',
power:'<path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/>',
eye:'<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>',
cut:'<circle cx="6" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><line x1="20" y1="4" x2="8.12" y2="15.88"/><line x1="14.47" y1="14.48" x2="20" y2="20"/><line x1="8.12" y1="8.12" x2="12" y2="12"/>',
file:'<path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><polyline points="13 2 13 9 20 9"/>',
moon:'<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>',
alert:'<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
check:'<polyline points="20 6 9 17 4 12"/>',
target:'<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/>',
bug:'<rect x="8" y="6" width="8" height="14" rx="4"/><path d="M8 10H4M8 15H4M16 10h4M16 15h4M9 4l2 2M15 4l-2 2"/>',
dots:'<circle cx="9" cy="6" r="1.3"/><circle cx="15" cy="6" r="1.3"/><circle cx="9" cy="12" r="1.3"/><circle cx="15" cy="12" r="1.3"/><circle cx="9" cy="18" r="1.3"/><circle cx="15" cy="18" r="1.3"/>'};
const ic=(n,s=20)=>`<svg viewBox="0 0 24 24" width="${s}" height="${s}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${IC[n]}</svg>`;
$$('[data-ic]').forEach(e=>e.innerHTML=ic(e.dataset.ic,+e.dataset.s||20));
$('#themeic').innerHTML=ic('moon');
function toast(t){const e=$('#toast');e.textContent=t;e.classList.add('on');clearTimeout(toast.t);toast.t=setTimeout(()=>e.classList.remove('on'),2200)}

/* liquid glass: a displacement map bends whatever sits behind each rim (Chromium only, others keep the blur) */
const D={bend:60,blur:3};
const map=(w,h,r,b)=>'data:image/svg+xml,'+encodeURIComponent(`<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}"><linearGradient id="x"><stop stop-color="#f00"/><stop offset="1" stop-color="#000"/></linearGradient><linearGradient id="y" x2="0" y2="1"><stop stop-color="#00f"/><stop offset="1" stop-color="#000"/></linearGradient><rect width="${w}" height="${h}" fill="#000"/><rect width="${w}" height="${h}" fill="url(#x)"/><rect width="${w}" height="${h}" fill="url(#y)" style="mix-blend-mode:screen"/><rect x="${b}" y="${b}" width="${w-2*b}" height="${h-2*b}" rx="${r}" fill="#808080" style="filter:blur(${b*.7}px)"/></svg>`);
function bend(el){
  if(!/Chrome\//.test(navigator.userAgent))return;
  const w=el.offsetWidth,h=el.offsetHeight,lens=el.id==='lens'||el.classList.contains('thumb');if(!w)return;
  const id=el.dataset.f||(el.dataset.f='f'+Math.random().toString(36).slice(2));
  const b=lens?Math.min(22,h*.3):Math.min(26,h*.25),r=Math.max(0,Math.min(lens?h/2:30,h/2)-b/2);
  document.getElementById(id)?.remove();
  $('#defs').insertAdjacentHTML('beforeend',`<filter id="${id}" x="0" y="0" width="100%" height="100%" color-interpolation-filters="sRGB"><feImage width="${w}" height="${h}" result="m" href="${map(w,h,r,b)}"/><feDisplacementMap in="SourceGraphic" in2="m" scale="${D.bend*(lens?1.4:1)}" xChannelSelector="R" yChannelSelector="B"/></filter>`);
  el.style.backdropFilter=`url(#${id}) blur(${lens?0:D.blur}px) saturate(170%)`;
}
const ro=new ResizeObserver(a=>a.forEach(x=>bend(x.target)));
$$('.g,#lens').forEach(el=>ro.observe(el));
addEventListener('pointermove',v=>{const g=v.target.closest?.('.g');if(g){const r=g.getBoundingClientRect();g.style.setProperty('--mx',v.clientX-r.left+'px');g.style.setProperty('--my',v.clientY-r.top+'px')}});

/* sliding glass segmented control: press, drag, release to snap (same spring as the nav lens) */
const segs=[];
function slideSeg(seg,pick){
  const th=document.createElement('i');th.className='thumb';seg.prepend(th);ro.observe(th);
  const bs=[...seg.querySelectorAll('button')],s={el:seg,cur:Math.max(0,bs.findIndex(b=>b.classList.contains('on'))),pos:0,vel:0,tg:0,held:false,hl:-1};
  const slot=i=>bs[i].offsetLeft,w=()=>bs[0].offsetWidth;
  const near=p=>bs.reduce((a,_,i)=>Math.abs(slot(i)-p)<Math.abs(slot(a)-p)?i:a,0);
  const clamp=p=>Math.max(slot(0),Math.min(slot(bs.length-1),p));
  s.draw=force=>{const d=s.tg-s.pos;if(!force&&!s.held&&Math.abs(d)<.05&&Math.abs(s.vel)<.05)return;
    s.vel+=d*.14;s.vel*=.74;s.pos+=s.vel;const st=Math.min(.25,Math.abs(s.vel)/80),sc=s.held?1.08:1;
    th.style.transform=`translate3d(${s.pos.toFixed(2)}px,0,0) scale(${(sc+st).toFixed(3)},${(sc-st/4).toFixed(3)})`;
    const n=near(s.pos);if(n!==s.hl){s.hl=n;bs.forEach((b,i)=>b.classList.toggle('on',i===n))}};
  s.geo=()=>{th.style.width=w()+'px';th.style.height=bs[0].offsetHeight+'px';th.style.top=bs[0].offsetTop+'px';s.pos=s.tg=slot(s.cur);s.vel=0;s.draw(1)};
  const ax=e=>e.clientX-seg.getBoundingClientRect().left;
  seg.addEventListener('pointerdown',e=>{s.held=true;seg.setPointerCapture(e.pointerId);s.tg=clamp(ax(e)-w()/2)});
  seg.addEventListener('pointermove',e=>{if(s.held)s.tg=clamp(ax(e)-w()/2)});
  const up=()=>{if(!s.held)return;s.held=false;const i=near(s.tg);s.tg=slot(i);s.draw(1);if(i!==s.cur){s.cur=i;pick&&pick(i,bs[i])}};
  seg.addEventListener('pointerup',up);seg.addEventListener('pointercancel',up);
  bs.forEach((b,i)=>b.addEventListener('click',e=>{if(e.detail===0&&i!==s.cur){s.cur=i;s.tg=slot(i);pick&&pick(i,b)}}));
  s.ro=new ResizeObserver(s.geo);s.ro.observe(seg);segs.push(s);return s}
(function sloop(){for(let i=segs.length;i--;){if(!segs[i].el.isConnected){segs[i].ro.disconnect();segs.splice(i,1)}else segs[i].draw()}requestAnimationFrame(sloop)})();

/* sliding glass nav: press, drag along the bar, release to snap */
const V=['home','scan','prot','fw','quar','tools','layout'],T=['Dashboard','Scan','Protection','Firewall','Quarantine','Tools','Layout'],TI=['shield','search','zap','grid','archive','tool','layout'];
const tabs=$('#tabs'),lens=$('#lens');
tabs.insertAdjacentHTML('beforeend',T.map((t,i)=>`<button class="tab${i?'':' on'}"><span class="ico">${ic(TI[i])}</span><span>${t}</span></button>`).join(''));
const btns=$$('#tabs .tab');
let cur=0,pos=0,vel=0,target=0,held=false,vert=true,size=46;
const slot=i=>vert?btns[i].offsetTop:btns[i].offsetLeft;
const near=p=>btns.reduce((a,_,i)=>Math.abs(slot(i)-p)<Math.abs(slot(a)-p)?i:a,0);
function geo(){vert=getComputedStyle(tabs).flexDirection==='column';const b=btns[0];size=vert?b.offsetHeight:b.offsetWidth;
  lens.style.width=(vert?tabs.clientWidth:size)+'px';lens.style.height=(vert?size:tabs.clientHeight)+'px';pos=target=slot(cur);vel=0;draw(true)}
let lastT='',hl=-1;
function draw(force){
  const d=target-pos;vel+=d*.14;vel*=.74;pos+=vel;
  const st=Math.min(.3,Math.abs(vel)/70),sq=Math.min(.06,Math.abs(vel)/500),sc=held?1.07:1;
  const t=vert?`translate3d(0,${pos.toFixed(2)}px,0) scale(${(sc-sq).toFixed(3)},${(sc+st).toFixed(3)})`:`translate3d(${pos.toFixed(2)}px,0,0) scale(${(sc+st).toFixed(3)},${(sc-sq).toFixed(3)})`;
  if(t!==lastT||force){lens.style.transform=t;lastT=t}
  const n=near(pos);if(n!==hl){hl=n;btns.forEach((b,i)=>b.classList.toggle('on',i===n))}
}
(function loop(){draw();requestAnimationFrame(loop)})();
function show(i){cur=i;$$('.view').forEach(v=>v.classList.toggle('on',v.id===V[i]));$('main').scrollTop=0;target=slot(i)}
const axis=e=>{const r=tabs.getBoundingClientRect();return vert?e.clientY-r.top:e.clientX-r.left};
const clampT=p=>Math.max(slot(0),Math.min(slot(btns.length-1),p));
let moved=0;
tabs.addEventListener('pointerdown',e=>{held=true;moved=0;tabs.setPointerCapture(e.pointerId);target=clampT(axis(e)-size/2)});
tabs.addEventListener('pointermove',e=>{if(held){moved++;target=clampT(axis(e)-size/2)}});
const release=()=>{if(!held)return;held=false;const i=near(target);show(i)};
tabs.addEventListener('pointerup',release);tabs.addEventListener('pointercancel',release);
btns.forEach((b,i)=>b.addEventListener('click',e=>{if(e.detail===0)show(i)}));
new ResizeObserver(geo).observe(tabs);
$$('[data-go]').forEach(b=>b.onclick=()=>show(+b.dataset.go));
$('#theme').onclick=()=>{const r=document.documentElement,dark=r.dataset.theme?r.dataset.theme==='dark':!matchMedia('(prefers-color-scheme:light)').matches;r.dataset.theme=dark?'light':'dark'};

/* draggable dashboard glass: pointer sets a target, the panel eases toward it, tilts with speed, and glides after release */
const dr=$$('#home .drag').map(el=>({el,x:0,y:0,tx:0,ty:0,r:0,s:1,ts:1,vx:0,vy:0,down:false,minX:0,maxX:0,minY:0,maxY:0}));
let zTop=5;
dr.forEach(o=>{
  o.el.insertAdjacentHTML('beforeend',`<span class="grip" aria-hidden="true">${ic('dots',18)}</span>`);
  o.el.addEventListener('pointerdown',e=>{
    if(e.target.closest('button,input,a,.sw'))return;
    if(e.pointerType==='touch'&&!e.target.closest('.grip'))return;
    const b=o.el.getBoundingClientRect(),m=$('main').getBoundingClientRect();
    o.down=true;o.px=e.clientX;o.py=e.clientY;o.ox=o.tx;o.oy=o.ty;o.vx=o.vy=0;o.ts=1.035;
    o.minX=m.left+4-(b.left-o.x);o.maxX=m.right-4-(b.right-o.x);o.minY=m.top+4-(b.top-o.y);o.maxY=m.bottom-4-(b.bottom-o.y);
    o.el.style.zIndex=++zTop;o.el.classList.add('lift');o.el.setPointerCapture(e.pointerId);e.preventDefault();
  });
  o.el.addEventListener('pointermove',e=>{
    if(!o.down)return;const nx=Math.max(o.minX,Math.min(o.maxX,o.ox+e.clientX-o.px)),ny=Math.max(o.minY,Math.min(o.maxY,o.oy+e.clientY-o.py));
    o.vx=o.vx*.6+(nx-o.tx)*.4;o.vy=o.vy*.6+(ny-o.ty)*.4;o.tx=nx;o.ty=ny;
  });
  const up=()=>{if(!o.down)return;o.down=false;o.ts=1;o.el.classList.remove('lift');
    o.tx=Math.max(o.minX,Math.min(o.maxX,o.tx+o.vx*9));o.ty=Math.max(o.minY,Math.min(o.maxY,o.ty+o.vy*9))};
  o.el.addEventListener('pointerup',up);o.el.addEventListener('pointercancel',up);
});
(function dloop(){
  for(const o of dr){
    const px=o.x;o.x+=(o.tx-o.x)*.16;o.y+=(o.ty-o.y)*.16;o.s+=(o.ts-o.s)*.2;
    const rot=Math.max(-5,Math.min(5,(o.x-px)*.35));o.r+=(rot-o.r)*.25;
    const t=`translate3d(${o.x.toFixed(2)}px,${o.y.toFixed(2)}px,0) rotate(${o.r.toFixed(3)}deg) scale(${o.s.toFixed(4)})`;
    if(o.t!==t){o.t=t;o.el.style.transform=t}
  }
  requestAnimationFrame(dloop);
})();
$('#reset').onclick=()=>{dr.forEach(o=>{o.tx=o.ty=0;o.ts=1});toast('Positions reset')};

/* layout editor: order, width and visibility of dashboard panels */
const PN=[['status','Protection status','shield',12,6],['threats','Known matches quarantined','ban',3,3],['files','Files inspected','search',3,3],['sites','Domains in blocklist','globe',3,3],['defs','Threat definitions updated','check',3,3],['act','Recent activity','alert',6,3],['quick','Quick switches','zap',6,3]];
const mk=()=>PN.map(p=>({id:p[0],name:p[1],ic:p[2],sp:p[3],min:p[4],hide:0})),SZ=[3,6,9,12];
let L=mk();
try{const sv=JSON.parse(localStorage.getItem('marsh-layout')||'null');if(Array.isArray(sv)){const m=Object.fromEntries(L.map(p=>[p.id,p])),o=[];
  sv.forEach(x=>{const p=m[x.id];if(p){if(SZ.includes(x.sp)&&x.sp>=p.min)p.sp=x.sp;p.hide=x.hide?1:0;o.push(p);delete m[x.id]}});L=[...o,...Object.values(m)]}}catch(e){}
function applyL(){
  L.forEach((p,i)=>{const el=$(`#dash [data-id="${p.id}"]`);el.style.setProperty('--o',i);el.style.setProperty('--sp',p.sp);el.style.setProperty('--spm',p.sp<=3?6:12);el.classList.toggle('off',!!p.hide)});
  $('#mini').innerHTML=L.map(p=>`<div class="${p.hide?'hid':''}" style="--sp:${p.sp}" title="${p.name}">${p.name}</div>`).join('');
  try{localStorage.setItem('marsh-layout',JSON.stringify(L.map(({id,sp,hide})=>({id,sp,hide}))))}catch(e){}}
function syncOrder(){const o=[...$('#lrows').children].map(x=>x.dataset.id);L.sort((a,b)=>o.indexOf(a.id)-o.indexOf(b.id));applyL()}
function drawRows(){
  const list=$('#lrows');list.innerHTML='';
  L.forEach(p=>{
    const d=document.createElement('div');d.className='item lrow';d.dataset.id=p.id;
    d.innerHTML=`<button class="lgrip" aria-label="Move ${p.name}. Use arrow keys or drag.">${ic('dots',18)}</button><span class="i">${ic(p.ic)}</span><div class="t"><b>${p.name}</b></div>`;
    const sg=document.createElement('div');sg.className='seg';
    sg.innerHTML=SZ.map((n,i)=>`<button${n===p.sp?' class="on"':''}>${['S','M','L','Full'][i]}</button>`).join('');d.append(sg);
    const b=sw(!p.hide,v=>{p.hide=v?0:1;applyL();toast(p.name+(v?' shown':' hidden'))});b.setAttribute('aria-label','Show '+p.name);d.append(b);list.append(d);
    slideSeg(sg,i=>{if(SZ[i]<p.min){toast(p.name+' needs at least half width');drawRows();return}p.sp=SZ[i];applyL()});
    const g=d.querySelector('.lgrip');
    g.addEventListener('keydown',e=>{if(e.key==='ArrowUp'&&d.previousElementSibling){e.preventDefault();list.insertBefore(d,d.previousElementSibling);syncOrder()}
      if(e.key==='ArrowDown'&&d.nextElementSibling){e.preventDefault();d.nextElementSibling.after(d);syncOrder()}});
    g.addEventListener('pointerdown',e=>{e.preventDefault();g.setPointerCapture(e.pointerId);d.classList.add('lift');const gy=e.clientY-d.getBoundingClientRect().top;
      const mv=ev=>{d.style.transform='';const y=ev.clientY-gy+d.offsetHeight/2;
        const nx=[...list.children].filter(x=>x!==d).find(x=>{const r=x.getBoundingClientRect();return y<r.top+r.height/2})||null;
        if(nx!==d.nextElementSibling)list.insertBefore(d,nx);
        d.style.transform=`translateY(${ev.clientY-gy-d.getBoundingClientRect().top}px)`};
      const up=()=>{g.removeEventListener('pointermove',mv);g.removeEventListener('pointerup',up);g.removeEventListener('pointercancel',up);d.classList.remove('lift');d.style.transform='';syncOrder()};
      g.addEventListener('pointermove',mv);g.addEventListener('pointerup',up);g.addEventListener('pointercancel',up)})})}
$('#lreset').onclick=()=>{L=mk();dr.forEach(o=>{o.tx=o.ty=0;o.ts=1});applyL();drawRows();toast('Layout restored')};
applyL();drawRows();

/* shields and quick switches */
const shields=[
 ['shield','Local-volume file monitoring','Best-effort user-mode observation of discovered fixed and removable drive roots while Marsh runs; not pre-execution interception',1],
 ['lock','Ransomware activity alerts','Canary and file-change alerts; no guaranteed prevention, process containment or rollback',1],
 ['plug','USB guard','Polls for new removable drives and scans them after detection',1],
 ['cpu','File analysis and ML prototype','Rule-based indicators are active; a validated trained ML model is not installed',1],
 ['globe','Browser and scam protection','Runs entirely through the Marsh Web Protection Chrome/Edge extension. Use its browser-toolbar popup to review protection and update signed domain rules.',0,'extension'],
];
function sw(on,cb){const b=document.createElement('button');b.className='sw';b.setAttribute('role','switch');b.setAttribute('aria-checked',!!on);b.onclick=()=>{const v=b.getAttribute('aria-checked')!=='true';b.setAttribute('aria-checked',v);cb&&cb(v)};return b}
const sws=[];
shields.forEach((s,i)=>{
  [['#shields',1],['#quick',0]].forEach(([sel,full])=>{if(!full&&i>2)return;
    const d=document.createElement('div');d.className='item';d.innerHTML=`<span class="i">${ic(s[0])}</span><div class="t"><b>${s[1]}</b>${full?`<small>${s[2]}</small>`:''}</div>`;
    let control;
    if (s[4] === 'extension') {
      control = document.createElement('span');
      control.className = 'pill';
      control.setAttribute('role', 'status');
      control.textContent = 'Extension-managed';
      sws[i] = [];
    } else {
      control = sw(s[3],v=>{s[3]=v?1:0;sws[i].forEach(x=>x.setAttribute('aria-checked',v));toast(s[1]+(v?' is on':' is off'));health()});
      (sws[i]=sws[i]||[]).push(control);
    }
    d.append(control);$(sel).append(d)})});
function health(){
  $('#heroTitle').textContent='Supplemental protection';
  $('#heroSub').textContent='Loading supplemental monitoring status. System-wide pre-execution interception is not yet implemented.';
  $('#ringIc').innerHTML='<img class="hero-emblem" src="../assets/shield-mark.png" alt="Marsh shield">';$('#ringIc').style.color='var(--mint)';
}
let tm=null,mode='Quick scan';health();

/* firewall mode selector */
const ND=['Home mode lets trusted devices on this network find this computer for sharing files and printers.','Public mode hides this computer from other devices on the network.','Lockdown blocks all incoming connections and blocks all incoming and outgoing connections until you switch back. Use it if you think this computer is compromised.'];
slideSeg($('#netmode'),i=>{window.onNetMode&&onNetMode(i);$('#netdesc').textContent=ND[i];toast(['Home','Public','Lockdown'][i]+' mode on')});

/* quarantine */
const q=[];
function drawQ(){const l=$('#qlist');l.innerHTML='';q.forEach((x,i)=>{const d=document.createElement('div');d.className='item';
  d.innerHTML=`<span class="i">${ic(x[0])}</span><div class="t"><b>${x[1]}</b><small>${x[2]}</small></div><span class="pill ${x[3]==='High'?'bd':'wr'}">${x[3]}</span>`;
  const r=document.createElement('button');r.className='btn sm';r.textContent='Restore';r.onclick=()=>{q.splice(i,1);drawQ();toast('Restored file')};
  const k=document.createElement('button');k.className='btn sm bad';k.textContent='Delete';k.onclick=()=>{q.splice(i,1);drawQ();toast('Deleted for good')};d.append(r,k);l.append(d)});
  $('#qempty').hidden=q.length>0}
drawQ();

/* tools */
[['trash','Junk cleaner','Preview selected old temporary files before cleanup.'],['power','Startup manager','Review supported Windows startup entries.'],['wifi','Windows VPN connections','Connect to VPN profiles already configured in Windows. Marsh does not provide VPN servers or a subscription.'],['mail','Email attachment scanner','Choose downloaded email attachments and scan them locally before opening. Does not connect to or monitor mailboxes.'],['camera','Camera & microphone privacy','Audit recorded app access and open the Windows privacy controls. Windows enforces permissions.'],['eye','Password breach check','Check a password using a privacy-preserving range query.'],['cut','File shredder','Overwrite selected files; SSD deletion cannot be guaranteed.'],['shield','Microsoft Defender','Check Windows Security, update Defender definitions, run native scans and review detection history.'],['search','Running app scan','Inspect the executable files for currently running Windows applications. Does not inspect process memory.'],['globe','Browser protection','Install the Marsh Web Protection extension for Chrome or Edge using signed domain definitions.']].forEach(t=>{
  const d=document.createElement('div');d.className='g card';d.innerHTML=`<div class="mode" style="cursor:default"><div class="big">${ic(t[0],34)}</div></div><h2>${t[1]}</h2><p>${t[2]}</p>`;
  const b=document.createElement('button');b.className='btn sm';b.style.marginTop='14px';b.textContent='Initializing…';b.disabled=true;b.title='Waiting for the secure application bridge to initialize';d.append(b);$('#toolgrid').append(d);ro.observe(d)});

/* flowing black and white ribbons, drawn small and scaled up so the silk stays soft */
const cv=$('#sky'),cx=cv.getContext('2d'),still=matchMedia('(prefers-reduced-motion:reduce)').matches;
let fl='255,255,255',fn=0;
function sizeSky(){cv.width=Math.ceil(innerWidth/4);cv.height=Math.ceil(innerHeight/4);if(still)flow(9000)}
function flow(ms){
  if(still||!(fn++%20))fl=getComputedStyle(document.documentElement).getPropertyValue('--fl').trim()||fl;
  const W=cv.width,H=cv.height,t=ms/1000,m=fl.startsWith('255')?1:1.7;cx.clearRect(0,0,W,H);cx.globalCompositeOperation='lighter';
  for(let k=0;k<9;k++){
    const base=H*(.14+.72*k/8),up=[],dn=[];
    for(let x=0;x<=W+4;x+=4){const u=x/W,y=base+Math.sin(u*3.1+t*.21+k*.9)*H*.17+Math.sin(u*6.3-t*.17+k*1.7)*H*.06,th=H*.035*(1+.9*Math.sin(u*4.2+t*.25+k*1.1));up.push([x,y-th]);dn.push([x,y+th])}
    const g=cx.createLinearGradient(0,0,W,0),c=.5+.3*Math.sin(t*.1+k);
    g.addColorStop(0,`rgba(${fl},0)`);g.addColorStop(c,`rgba(${fl},${.12*m})`);g.addColorStop(1,`rgba(${fl},0)`);
    cx.beginPath();up.forEach(q=>cx.lineTo(q[0],q[1]));dn.reverse().forEach(q=>cx.lineTo(q[0],q[1]));cx.closePath();
    cx.fillStyle=g;cx.fill();cx.strokeStyle=g;cx.lineWidth=1;cx.stroke()}}
sizeSky();addEventListener('resize',sizeSky);
$('#theme').addEventListener('click',()=>still&&flow(9000));
if(!still)requestAnimationFrame(function f(ms){flow(ms);requestAnimationFrame(f)});
