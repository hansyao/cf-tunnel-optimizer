'use strict';
const $ = id => document.getElementById(id);
const text = (id,v) => {$(id).textContent = v ?? '—'};
const fmt = n => n == null ? '—' : Number(n.toFixed(2));
const pct = n => n == null ? '—' : `${(100*n).toFixed(2)}%`;
const nameOf = p => ({quic:'QUIC',http2:'HTTP/2',mixed:'混合',unknown:'未知',auto:'Auto'})[p] ?? '—';
const time = s => new Date(s*1000).toLocaleString('zh-CN',{hour12:false});
async function get(path) {
  const r = await fetch('/api/'+path);
  if (!r.ok) throw Error('无法读取监控数据');
  return r.json();
}
function table(id,headers,rows) {
  if (!rows.length) return text(id,'暂无数据');
  const t=document.createElement('table');
  for (const [i,row] of [headers,...rows].entries()) {
    const tr=t.insertRow();
    for (const value of row) {
      const cell=document.createElement(i?'td':'th');cell.textContent=value??'—';tr.append(cell);
    }
  }
  $(id).replaceChildren(t);
}
let last;
function chart(r,id='chart',events=[]) {
  const cv=$(id), c=cv.getContext('2d'), d=window.devicePixelRatio||1;
  const w=cv.clientWidth,h=cv.clientHeight;cv.width=w*d;cv.height=h*d;c.scale(d,d);
  const max=Math.max(10,...r.trend.map(x=>x[2]))*1.15, span=r.hours*3600, end=Date.now()/1000;
  c.font='12px system-ui';c.fillStyle='#587084';c.strokeStyle='#e4ecf1';
  for(let i=0;i<4;i++) {const y=10+i*(h-36)/3;c.fillText(Math.round(max*(3-i)/3),0,y+5);c.beginPath();c.moveTo(40,y);c.lineTo(w,y);c.stroke()}
  c.fillText(time(end-span),40,h-3);c.fillText('现在',w-30,h-3);
  if(!r.trend.length) c.fillText('暂无 RTT 样本',w/2-36,h/2);
  for(const e of events.filter(e=>e.event==='ready'&&end-e.ts<=span)) {
    const x=40+(w-43)*(1-(end-e.ts)/span);c.strokeStyle='#edbb78';c.beginPath();c.moveTo(x,10);c.lineTo(x,h-26);c.stroke();
  }
  for(const [p,color] of [['quic','#00796b'],['http2','#6358bd']]) {
    c.strokeStyle=color;c.fillStyle=color;c.lineWidth=2;let prev;
    for(const [ts,proto,value] of r.trend) {
      if(proto!==p) continue;
      const x=40+(w-43)*Math.max(0,1-(end-ts)/span),y=10+(1-value/max)*(h-36);
      if(prev && ts-prev.ts<=span/120) {c.beginPath();c.moveTo(prev.x,prev.y);c.lineTo(x,y);c.stroke()}
      c.beginPath();c.arc(x,y,2.5,0,Math.PI*2);c.fill();prev={ts,x,y};
    }
  }
}
function redraw(){if(!last)return;chart(last.r);if(last.test)chart(last.test,'shadowChart',last.events)}
let schedule;
function countdown(){
  if(!schedule)return;
  const now=Date.now()/1000, parts=[];
  const next=(t,label)=>parts.push(`${label} ${time(t)}（${Math.ceil(t-now)} 秒后）`);
  if(schedule.rotate&&!schedule.rotation?.paused){
    const t=(Math.floor(now/1800)+1)*1800;
    next(t,'计划窗口 '+nameOf((Math.floor(t/1800)+Math.floor(t/86400))%2?'quic':'http2'));
  }
  if(schedule.probe)next((Math.floor((now-300)/1800)+1)*1800+300,'计划探测');
  text('next',parts.join(' · '));
}
function render(s,r,b,events,sys,t,sr,a,probes) {
  const rotations=a.rotation?.events??[];
  $('shadow').hidden=!t;
  last={r,test:t?sr:null,events:rotations};redraw();
  if(t){
    text('shadowTime',`${time(t.ts)} · ${!t.observed?'采集不可用':t.warmup?'切换 / 预热中':'采样中'} · 策略 ${nameOf(t.policy)}`);
    text('shadowProtocol',nameOf(t.protocol));text('shadowReady',t.observed?t.ready:null);text('shadowBusy',t.inflight);
    const sorted=t.edges.map(e=>e.rtt_ms).filter(v=>v!=null).sort((a,b)=>a-b);
    text('shadowRtt',fmt(sorted[Math.ceil(sorted.length/2)-1]));
    const advice=sr.recommendation==='insufficient_data'?'数据不足':sr.recommendation==='no_clear_winner'?'无明确差异':'优先复测 '+nameOf(sr.recommendation);
    text('shadowSummary',`链路对照：${advice} · 已排除预热 ${sr.warmup} · 采集失败 ${sr.unavailable} · 无法归属 ${sr.unattributed} · 橙线为计划切换完成时间`);
  }
  schedule=a;countdown();
  const flag=on=>on?'已启用':'未启用';
  text('schedule',`轮换定时器 ${flag(a.rotate)} · 看门狗 ${flag(a.watch)} · 双协议探测 ${flag(a.probe)} · 连续失败 ${a.rotation?.failures??0}${a.rotation?.paused?' · 已暂停':''}`);
  const labels={begin:'开始',ready:'就绪',failed:'失败',rollback:'已恢复',hold:'维持',skipped:'跳过'};
  table('rotations',['时间','状态','测试协议','切换秒数'],rotations.slice(0,20).map(e=>[time(e.ts),labels[e.event]??e.event,nameOf(e.protocol),e.seconds]));
  const rate=x=>x[0]?pct(x[1]/x[0]):'—';
  table('probeTrend',['完成时间','QUIC','TCP/TLS','h2 ALPN / TLS'],probes.recent.slice().reverse().map(([ts,[q,h]])=>[time(ts),rate(q),rate(h),`${h[2]} / ${h[1]}`]));
  text('error',!s?.observed?'当前采集不可用，请检查 cloudflared 及指标端口':'');
  text('time',s?`采样于 ${time(s.ts)}`:'等待首次采样');text('protocol',nameOf(s?.protocol));
  text('policy',`策略：${nameOf(s?.policy)}`);text('ready',s?.observed?s.ready:null);text('inflight',`在途请求：${s?.inflight??'—'}`);
  const edges=s?.edges??[], values=edges.map(e=>e.rtt_ms).filter(x=>x!=null).sort((a,b)=>a-b);
  text('rtt',fmt(values[Math.ceil(values.length/2)-1]));text('errors',pct(r[s?.protocol]?.error_ratio));
  text('coverage',`采集失败 ${r.unavailable} · 无法归属 ${r.unattributed} · 无效记录 ${r.corrupt}`);
  const groups=t?[['生产',s,r],['测试',t,sr]]:[['生产',s,r]];
  table('connections',['来源','#','Edge IP','POP','协议','RTT ms','最低 ms','丢包','重传','拥塞窗口'],groups.flatMap(([role,item])=>(item?.edges??[]).map(e=>[role,e.index,e.ip,e.pop,nameOf(e.protocol),fmt(e.rtt_ms),fmt(e.min_ms),e.lost,e.retrans,e.cwnd_bytes!=null?`${e.cwnd_bytes} B`:e.cwnd_segments!=null?`${e.cwnd_segments} 段`:null])));
  const fields={samples:'样本',seconds:'有效秒数',requests:'请求',full_ratio:'满连接率',rtt_coverage:'RTT 覆盖',p50_ms:'P50 ms',p95_ms:'P95 ms',max_ms:'最大 ms',jitter_p95_ms:'相邻变化 P95 ms',error_ratio:'请求错误率',gateway_ratio:'502/504 比例',registrations_per_hour:'注册次数 / 小时',lost_delta:'QUIC 丢包增量',retrans_delta:'TCP 重传增量',score:'评分'};
  table('stats',['窗口指标',...groups.flatMap(([role])=>[role+' QUIC',role+' HTTP/2'])],Object.entries(fields).map(([k,v])=>[v,...groups.flatMap(([,,report])=>[report.quic,report.http2].map(x=>k.endsWith('ratio')||k==='rtt_coverage'?pct(x[k]):fmt(x[k])))]));
  table('observed',['来源','IP','协议','样本','P95 ms'],groups.flatMap(([role,,report])=>report.edges.map(x=>[role,x.ip,nameOf(x.protocol),x.samples,fmt(x.p95_ms)])));
  text('benchTime',b?time(b.ts):'尚未运行 benchmark --save');
  const probeRow=x=>[x.ip,x.protocol==='http2'?'TCP/TLS':'QUIC',`${x.ok}/${x.attempts}`,x.alpn_ok,x.p50_ms,x.p95_ms,x.max_ms,x.score];
  const cols=['IP','预检','握手通过','ALPN 成功','P50 ms','P95 ms','最大 ms','评分'];
  table('candidates',cols,(b?.candidates??[]).map(probeRow));
  text('rankingTitle',`窗口排名 · ${probes.batches} 批`);
  table('ranking',[...cols,'连续全失败批次'],probes.candidates.sort((a,b)=>(b.score??-1)-(a.score??-1)).map(x=>[...probeRow(x),x.failed_batches]));
  const p=r.recommendation, winner=['quic','http2'].includes(p);
  text('advice',winner?`建议复测 ${nameOf(p)} · ${r[p].score} 分`:p==='no_clear_winner'?'差异不显著，保留当前配置':'数据不足，暂不推荐切换');
  text('preview',winner?`预览：TUNNEL_TRANSPORT_PROTOCOL=${p} · 30 分钟后自动还原`:'默认只读 · 不修改 DNS 或传输协议');
  table('log',['时间','事件','目标协议','期限（分钟）'],events.map(e=>[time(e.ts),e.event,nameOf(e.protocol),e.minutes]));
  table('sys',['参数','当前值'],Object.entries(sys));
}
let generation=0;
async function refresh(){
  const current=++generation;
  const range='?hours='+$('hours').value;
  try{const data=await Promise.all(['status','report'+range,'benchmark','experiments','doctor','shadow','shadow/report'+range,'automation','probes'+range].map(get));if(current===generation)render(...data)}catch{ text('error','监控读取失败，当前显示可能已过期') }
}
for(const b of document.querySelectorAll('nav button')) b.onclick=()=>{
  for(const other of document.querySelectorAll('nav button')){other.setAttribute('aria-selected',String(b===other));$(other.dataset.tab).hidden=b!==other}
};
$('hours').onchange=refresh;window.onresize=redraw;refresh();setInterval(refresh,30000);setInterval(countdown,1000);