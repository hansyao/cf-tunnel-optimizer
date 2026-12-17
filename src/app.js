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
function chart(r) {
  const cv=$('chart'), c=cv.getContext('2d'), d=window.devicePixelRatio||1;
  const w=cv.clientWidth,h=cv.clientHeight;cv.width=w*d;cv.height=h*d;c.scale(d,d);
  const max=Math.max(10,...r.trend.map(x=>x[2]))*1.15, span=r.hours*3600, end=Date.now()/1000;
  c.font='12px system-ui';c.fillStyle='#587084';c.strokeStyle='#e4ecf1';
  for(let i=0;i<4;i++) {const y=10+i*(h-36)/3;c.fillText(Math.round(max*(3-i)/3),0,y+5);c.beginPath();c.moveTo(40,y);c.lineTo(w,y);c.stroke()}
  c.fillText(time(end-span),40,h-3);c.fillText('现在',w-30,h-3);
  if(!r.trend.length) c.fillText('暂无 RTT 样本',w/2-36,h/2);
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
function render(s,r,b,events,sys) {
  last=r;chart(r);
  text('error',!s?.observed?'当前采集不可用，请检查 cloudflared 及指标端口':'');
  text('time',s?`采样于 ${time(s.ts)}`:'等待首次采样');text('protocol',nameOf(s?.protocol));
  text('policy',`策略：${nameOf(s?.policy)}`);text('ready',s?.observed?s.ready:null);text('inflight',`在途请求：${s?.inflight??'—'}`);
  const edges=s?.edges??[], values=edges.map(e=>e.rtt_ms).filter(x=>x!=null).sort((a,b)=>a-b);
  text('rtt',fmt(values[Math.ceil(values.length/2)-1]));text('errors',pct(r[s?.protocol]?.error_ratio));
  text('coverage',`采集失败 ${r.unavailable} · 无法归属 ${r.unattributed} · 无效记录 ${r.corrupt}`);
  table('connections',['#','Edge IP','POP','协议','RTT ms','最低 ms','丢包','重传','拥塞窗口'],edges.map(e=>[e.index,e.ip,e.pop,nameOf(e.protocol),fmt(e.rtt_ms),fmt(e.min_ms),e.lost,e.retrans,e.cwnd_bytes!=null?`${e.cwnd_bytes} B`:e.cwnd_segments!=null?`${e.cwnd_segments} 段`:null]));
  const fields={samples:'样本',seconds:'有效秒数',requests:'请求',full_ratio:'满连接率',rtt_coverage:'RTT 覆盖',p50_ms:'P50 ms',p95_ms:'P95 ms',max_ms:'最大 ms',jitter_p95_ms:'相邻变化 P95 ms',error_ratio:'请求错误率',gateway_ratio:'502/504 比例',registrations_per_hour:'注册次数 / 小时',lost_delta:'QUIC 丢包增量',retrans_delta:'TCP 重传增量',score:'评分'};
  table('stats',['窗口指标','QUIC','HTTP/2'],Object.entries(fields).map(([k,v])=>[v,...[r.quic,r.http2].map(x=>k.endsWith('ratio')||k==='rtt_coverage'?pct(x[k]):fmt(x[k]))]));
  table('observed',['IP','协议','样本','P95 ms'],r.edges.map(x=>[x.ip,nameOf(x.protocol),x.samples,fmt(x.p95_ms)]));
  text('benchTime',b?time(b.ts):'尚未运行 benchmark --save');
  table('candidates',['IP','协议','ALPN','通过','P50 ms','P95 ms','评分'],(b?.candidates??[]).map(x=>[x.ip,nameOf(x.protocol),x.alpn||'未协商',`${x.ok}/${x.attempts}`,x.p50_ms,x.p95_ms,x.score]));
  const p=r.recommendation, winner=['quic','http2'].includes(p);
  text('advice',winner?`建议复测 ${nameOf(p)} · ${r[p].score} 分`:p==='no_clear_winner'?'差异不显著，保留当前配置':'数据不足，暂不推荐切换');
  text('preview',winner?`预览：TUNNEL_TRANSPORT_PROTOCOL=${p} · 30 分钟后自动还原`:'默认只读 · 不修改 DNS 或传输协议');
  table('log',['时间','事件','目标协议','期限（分钟）'],events.map(e=>[time(e.ts),e.event,nameOf(e.protocol),e.minutes]));
  table('sys',['参数','当前值'],Object.entries(sys));
}
let generation=0;
async function refresh(){
  const current=++generation;
  try{const data=await Promise.all(['status','report?hours='+$('hours').value,'benchmark','experiments','doctor'].map(get));if(current===generation)render(...data)}catch{ text('error','监控读取失败，当前显示可能已过期') }
}
for(const b of document.querySelectorAll('nav button')) b.onclick=()=>{
  for(const other of document.querySelectorAll('nav button')){other.setAttribute('aria-selected',String(b===other));$(other.dataset.tab).hidden=b!==other}
};
$('hours').onchange=refresh;window.onresize=()=>last&&chart(last);refresh();setInterval(refresh,30000);