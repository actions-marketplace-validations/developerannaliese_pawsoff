'use strict';

function menubarPage(port) {
  return `<!doctype html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline' https://rsms.me https://fonts.googleapis.com; font-src https://rsms.me https://fonts.gstatic.com; script-src 'unsafe-inline'; connect-src http://127.0.0.1:${port};">
<link rel="stylesheet" href="https://rsms.me/inter/inter.css">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Montserrat:wght@400;500;600;700&display=swap">
<title>PawsOff</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
:root,[data-theme="light"]{
  --bg:transparent;--fg:#09090b;--sub:#71717a;--dim:#a1a1aa;--line:rgba(0,0,0,.08);
  --glass:rgba(255,255,255,.45);--glass-border:rgba(0,0,0,.06);
  --r:10px;
}
[data-theme="dark"]{
  --bg:transparent;--fg:#fafafa;--sub:#a1a1aa;--dim:#3f3f46;--line:rgba(255,255,255,.08);
  --glass:rgba(0,0,0,.25);--glass-border:rgba(255,255,255,.08);
  color-scheme:dark;
}
[data-theme="dark"] body{background:transparent}
html,body{height:100%;overflow:hidden}
body{background:#fff;color:var(--fg);font:13px/1.5 'Montserrat','Montserrat',system-ui,sans-serif;-webkit-font-smoothing:antialiased;display:flex;flex-direction:column}

/* ── Header ── */
header{background:#09090b;color:#fafafa;padding:36px 20px 0;display:flex;align-items:center;gap:10px;flex-shrink:0;-webkit-app-region:drag}
header .logo{width:24px;height:24px;flex-shrink:0}
header .brand{font:700 14px/1 'Montserrat',sans-serif;letter-spacing:-.02em}
header .spacer{flex:1}
header .pill{font:9px/1.2 'Montserrat',system-ui,sans-serif;font-weight:600;padding:3px 10px;border-radius:10px;-webkit-app-region:no-drag;letter-spacing:.01em}
.sp-on{background:rgba(255,255,255,.1);color:rgba(255,255,255,.6)}
.sp-idle{background:rgba(255,255,255,.05);color:rgba(255,255,255,.3)}
.sp-off{background:rgba(248,113,113,.12);color:#fca5a5}
header .tb{all:unset;cursor:pointer;font-size:13px;opacity:.35;-webkit-app-region:no-drag;transition:opacity .15s;padding:0 2px}
header .tb:hover{opacity:.75}

/* ── Nav ── */
nav{display:flex;padding:0 14px;background:#09090b;flex-shrink:0}
nav button{all:unset;cursor:pointer;padding:12px 16px 13px;font:11.5px/1 'Montserrat',system-ui,sans-serif;font-weight:500;color:rgba(255,255,255,.3);letter-spacing:.01em;position:relative;transition:color .12s}
nav button:hover{color:rgba(255,255,255,.7)}
nav button.on{color:#fff}
nav button.on::after{content:"";position:absolute;bottom:0;left:8px;right:8px;height:2px;background:#fff;border-radius:1px}

/* ── Page ── */
.page{flex:1;overflow-y:auto;padding:16px 18px}
.page[hidden]{display:none}

/* ── Stats ── */
.stats{display:flex;gap:14px;margin-bottom:18px;padding:10px 14px;background:var(--glass);border:1px solid var(--glass-border);border-radius:var(--r)}
.stat{display:flex;align-items:baseline;gap:4px}
.stat .n{font:700 13px/1 'Montserrat',system-ui,sans-serif;font-variant-numeric:tabular-nums}
.stat .l{font:9.5px/1 'Montserrat',system-ui,sans-serif;color:var(--sub);font-weight:400}

/* ── Card — glass ── */
.card{background:none;border:none;border-radius:0;margin-bottom:18px;overflow:visible}
.card-h{font:12px/1.4 'Montserrat',system-ui,sans-serif;font-weight:600;color:var(--fg);padding:9px 0;letter-spacing:.01em;background:none;border:none;border-bottom:2px solid var(--fg);margin-bottom:0}
[data-theme="dark"] .card-h{background:none;color:#fafafa;border-bottom:2px solid #fafafa}
.card-r{display:flex;align-items:center;padding:9px 0;border-bottom:1px solid var(--line);font:12px/1.5 'Montserrat',system-ui,sans-serif;gap:10px}
.card-r:first-of-type{border-top:none}
.card-r .k{flex:1;font-weight:500}
.card-r .v{font:11px/1.4 'Montserrat',system-ui,sans-serif;color:var(--sub);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:50%}
.card-r .v.on{color:var(--fg);font-weight:600}
.card-r .v.off{color:var(--dim)}

/* ── Toggle ── */
.tog{width:30px;height:17px;border-radius:9px;background:var(--dim);position:relative;cursor:pointer;flex-shrink:0;transition:background .2s}
.tog.on{background:var(--fg)}
.tog::after{content:"";position:absolute;width:13px;height:13px;border-radius:50%;background:#fff;top:2px;left:2px;transition:left .15s;box-shadow:0 .5px 2px rgba(0,0,0,.12)}
.tog.on::after{left:15px}
[data-theme="dark"] .tog::after{background:var(--bg)}

/* ── Tag ── */
.tag{display:inline-block;font:9px/1.3 'Montserrat',system-ui,sans-serif;font-weight:600;padding:2px 7px;border-radius:3px;background:var(--line);color:var(--sub)}

/* ── Bar chart ── */
.br{display:flex;align-items:center;gap:7px;padding:3px 0;font-size:10px}
.br .bl{min-width:50px;font:9.5px/1 'Montserrat',system-ui,sans-serif;color:var(--sub)}
.br .bt{flex:1;height:4px;background:var(--line);border-radius:2px;overflow:hidden}
.br .bf{height:100%;background:var(--fg);border-radius:2px;opacity:.2}
.br .bn{min-width:24px;text-align:right;font:9.5px/1 'Montserrat',system-ui,sans-serif;color:var(--dim)}

/* ── Inputs ── */
.inp-row{display:flex;gap:6px;margin-bottom:8px}
.inp{background:var(--glass);border:1px solid var(--glass-border);border-radius:7px;padding:7px 10px;font:11.5px 'Montserrat',system-ui,sans-serif;color:var(--fg);outline:none;flex:1;transition:border-color .12s}
.inp:focus{border-color:var(--fg)}
.inp::placeholder{color:var(--dim)}
select.inp{flex:0;width:auto;color:var(--sub)}
.btn{border:none;border-radius:7px;padding:7px 14px;font:11.5px 'Montserrat',system-ui,sans-serif;font-weight:600;cursor:pointer;transition:all .15s}
.btn:hover{opacity:.8}
.btn-p{background:var(--fg);color:#fafafa}
.btn-s{background:var(--line);color:var(--fg)}

.loading{display:flex;align-items:center;justify-content:center;padding:40px;color:var(--dim);font-size:11.5px;gap:8px}
.spin{width:14px;height:14px;border:2px solid var(--line);border-top-color:var(--fg);border-radius:50%;animation:spin .6s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.container{background:var(--glass);border:none;border-radius:var(--r);padding:0;margin-bottom:18px;overflow:hidden}
.container .card-h{padding:9px 14px;border-bottom:2px solid var(--fg)}
.container .card-r{padding:9px 14px}
.empty{color:var(--dim);text-align:center;padding:28px 16px;font-size:11.5px;line-height:1.6}
footer{padding:8px 18px;border-top:1px solid var(--glass-border);font:9.5px/1.5 'Montserrat',system-ui,sans-serif;color:var(--dim);display:flex;justify-content:space-between;flex-shrink:0;background:var(--glass);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px)}
footer a{color:var(--sub);text-decoration:none;font-weight:600}
footer a:hover{color:var(--fg)}
</style>
</head>
<body>

<header>
  <svg class="logo" width="24" height="24" viewBox="0 0 24 24" fill="none"><ellipse cx="7" cy="5" rx="2.2" ry="2.8" fill="#fff"/><ellipse cx="17" cy="5" rx="2.2" ry="2.8" fill="#fff"/><ellipse cx="4" cy="11" rx="2" ry="2.5" fill="#fff"/><ellipse cx="20" cy="11" rx="2" ry="2.5" fill="#fff"/><path d="M12 10c-3.5 0-6 2.5-6 5.2 0 2.8 2.2 5.3 6 5.3s6-2.5 6-5.3C18 12.5 15.5 10 12 10Z" fill="#fff"/></svg>
  <span class="brand">PawsOff</span>
  <span class="spacer"></span>
  <span class="pill sp-on" id="pill">Protected</span>
  <button class="tb" id="tb" onclick="toggleTheme()" title="Toggle theme">☾</button>
</header>

<nav id="nav">
  <button class="on" data-p="home">Home</button>
  <button data-p="activity">Activity</button>
  <button data-p="vault">Vault</button>
  <button data-p="model">Model</button>
  <button data-p="setup">Setup</button>
</nav>

<div class="page" id="p-home"><div class="loading" id="home-loading"><div class="spin"></div>Loading</div>
  <div class="stats">
    <div class="stat"><div class="n" id="h-red">0</div><div class="l">redacted</div></div>
    <div class="stat"><div class="n" id="h-blk">0</div><div class="l">blocked</div></div>
    <div class="stat"><div class="n" id="h-wrn">0</div><div class="l">warned</div></div>
    <div class="stat"><div class="n" id="h-ses">0</div><div class="l">sessions</div></div>
  </div>
  <div style="font-size:11px;color:var(--dim);margin-bottom:14px">Protection status and activity since last reset.</div>
  <div class="card container">
    <div class="card-h">Controls</div>
    <div class="card-r"><span class="k">HTTP gateway</span><div class="tog" id="t-gw" onclick="togGW()"></div></div>
    <div class="card-r"><span class="k">TLS proxy</span><div class="tog" id="t-px" onclick="togPX()"></div></div>
  </div>
  <div class="card">
    <div class="card-h">System</div>
    <div style="font-size:11px;color:var(--dim);padding:6px 0 2px">Current configuration and health.</div>
    <div class="card-r"><span class="k">Policy</span><span class="v" id="h-pol">-</span></div>
    <div class="card-r"><span class="k">Vault</span><span class="v" id="h-vlt">-</span></div>
    <div class="card-r"><span class="k">Audit</span><span class="v" id="h-aud">-</span></div>
    <div class="card-r"><span class="k">Redaction</span><span class="v" id="h-rdx">-</span></div>
    <div class="card-r"><span class="k">Mode</span><span class="v" id="h-mod">-</span></div>
    <div class="card-r"><span class="k">Version</span><span class="v" id="h-ver">-</span></div>
  </div>
</div>

<div class="page" id="p-activity" hidden style="padding-bottom:0">
  <div class="card" id="act-card" style="max-height:100%;display:flex;flex-direction:column;margin-bottom:0">
    <div class="card-h">Recent activity</div>
    <div id="act-list" style="overflow-y:auto;flex:1"></div>
  </div>
</div>

<div class="page" id="p-vault" hidden>
  <div class="card"><div class="card-h">Vault mappings</div><div style="font-size:11px;color:var(--dim);padding:6px 0 2px">When PawsOff redacts a value (like an email address), it stores the real value here and gives the AI a fake one instead. These counts show how many real values are stored by type.</div><div id="v-bars"></div></div>
  <div class="card container">
    <div class="card-h">Custom variables</div>
    <div style="padding:6px 14px 10px">
      <div style="font-size:11px;color:var(--sub);margin-bottom:8px">Map terms so PawsOff always catches them.</div>
      <div class="inp-row">
        <input class="inp" id="cv-l" placeholder="Label" style="flex:.35">
        <input class="inp" id="cv-p" placeholder="Regex pattern">
        <button class="btn btn-p" onclick="addCV()">Add</button>
      </div>
    </div>
  </div>
  <div class="card container">
    <div class="card-h">Encryption</div>
    <div class="card-r"><span class="k">Algorithm</span><span class="v on">AES-256-GCM</span></div>
    <div class="card-r"><span class="k">Key derivation</span><span class="v on">HKDF</span></div>
    <div class="card-r"><span class="k">Mappings</span><span class="v" id="v-total">-</span></div>
  </div>
</div>

<div class="page" id="p-model" hidden>
  <div class="card container"><div class="card-h">Ollama</div><div id="m-status" style="padding:4px 14px 10px">Checking...</div></div>
  <div class="card">
    <div class="card-h">Installed models</div>
    <div id="m-models"><div class="empty">Checking...</div></div>
  </div>
  <div class="card container">
    <div class="card-h">Pull a model</div>
    <div style="padding:6px 14px 10px">
      <div style="font-size:11px;color:var(--sub);margin-bottom:8px">Download any Ollama model. Use pawsoff-detect for PII, or add general models like llama3.2, mistral, etc.</div>
      <div class="inp-row">
        <input class="inp" id="pull-name" placeholder="Model name  e.g. pawsoff-detect, llama3.2:3b">
        <button class="btn btn-p" onclick="pullM()">Pull</button>
      </div>
      <div id="pull-status"></div>
    </div>
  </div>
  <div class="card container">
    <div class="card-h">What PawsOff detects</div>
    <div style="padding:8px 14px 10px;display:flex;flex-wrap:wrap;gap:4px">
      <span class="tag">Email</span><span class="tag">Phone</span><span class="tag">Name</span><span class="tag">Address</span><span class="tag">DOB</span><span class="tag">Card</span><span class="tag">Secret</span>
      <span class="tag">TFN</span><span class="tag">ABN</span><span class="tag">Medicare</span><span class="tag">BSB</span>
      <span class="tag">SSN</span><span class="tag">NINO</span><span class="tag">NHS</span><span class="tag">IBAN</span><span class="tag">Passport</span>
    </div>
  </div>
</div>

<div class="page" id="p-setup" hidden>
  <div class="card">
    <div class="card-h">Policy</div>
    <div class="card-r"><span class="k">File</span><span class="v" id="s-file">-</span></div>
    <div class="card-r"><span class="k">Rules</span><span class="v" id="s-rules">-</span></div>
    <div class="card-r"><span class="k">Redaction</span><span class="v" id="s-redact">-</span></div>
    <div class="card-r"><span class="k">Mode</span><span class="v" id="s-mode">-</span></div>
    <div class="card-r"><span class="k">Local model</span><span class="v" id="s-lm">-</span></div>
  </div>
  <div class="card">
    <div class="card-h">Paths</div>
    <div class="card-r"><span class="k">Home</span><span class="v" id="s-home" style="font-size:10px;max-width:55%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">-</span></div>
    <div class="card-r"><span class="k">Root</span><span class="v" id="s-root" style="font-size:10px;max-width:55%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">-</span></div>
  </div>
  <div class="card container">
    <div class="card-h">Data</div>
    <div class="card-r"><span class="k">Clear current session</span><button class="btn btn-s" onclick="clearData('session')">Clear</button></div>
    <div class="card-r"><span class="k">Reset vault mappings</span><button class="btn btn-s" onclick="clearData('vault')">Reset</button></div>
    <div class="card-r"><span class="k">Delete all local data</span><button class="btn btn-s" style="color:#ef4444" onclick="clearData('all')">Delete All</button></div>
  </div>
</div>

<footer>
  <span>Everything stays on this machine</span>
  <a href="https://pawsoff.mdkt.dev" target="_blank">pawsoff.dev</a>
</footer>

<script>
var API='http://127.0.0.1:${port}',cur='home';
var $=function(id){return document.getElementById(id)};
var esc=function(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":"&#39;"}[c]})};
function ago(ts){if(!ts)return'';var s=(Date.now()-new Date(ts).getTime())/1000;return s<10?'now':s<60?~~s+'s':s<3600?~~(s/60)+'m':s<86400?~~(s/3600)+'h':new Date(ts).toLocaleDateString()}
function fj(p,m,b){var o={method:m||'GET'};if(b){o.headers={'Content-Type':'application/json'};o.body=JSON.stringify(b)}return fetch(API+p,o).then(function(r){return r.json()}).catch(function(){return null})}

function setTheme(t){document.documentElement.setAttribute('data-theme',t);localStorage.setItem('pawsoff-theme',t);$('tb').textContent=t==='dark'?'☀':'☾'}
window.toggleTheme=function(){setTheme(document.documentElement.getAttribute('data-theme')==='dark'?'light':'dark')};
(function(){var s=localStorage.getItem('pawsoff-theme');if(s)setTheme(s);else if(matchMedia('(prefers-color-scheme:dark)').matches)setTheme('dark')})();

$('nav').onclick=function(e){var b=e.target.closest('button');if(!b)return;cur=b.dataset.p;
  document.querySelectorAll('nav button').forEach(function(x){x.className=x.dataset.p===cur?'on':''});
  ['home','activity','vault','model','setup'].forEach(function(t){$('p-'+t).hidden=t!==cur});go()};

async function goHome(){
  var s=await fj('/status'),t=await fj('/stats');if(!s)return;
  var ld=$('home-loading');if(ld)ld.remove();
  var active=s.gateway.running||s.proxy.running;
  $('pill').textContent=s.healthy?(active?'Protected':'Idle'):'Offline';
  $('pill').className='pill '+(s.healthy?(active?'sp-on':'sp-idle'):'sp-off');
  if(t){$('h-red').textContent=t.redactions;$('h-blk').textContent=t.blocked;$('h-wrn').textContent=t.warned;$('h-ses').textContent=t.sessions}
  $('t-gw').className='tog'+(s.gateway.running?' on':'');$('t-px').className='tog'+(s.proxy.running?' on':'');
  $('h-pol').textContent=s.policy?s.policy.ruleCount+' rules':'None';$('h-pol').className='v'+(s.policy?' on':' off');
  $('h-vlt').textContent=s.vault?'Encrypted':'Not set up';$('h-vlt').className='v'+(s.vault?' on':' off');
  $('h-aud').textContent=s.auditLog?'Active':'None';$('h-aud').className='v'+(s.auditLog?' on':' off');
  $('h-rdx').textContent=s.policy&&s.policy.redactionEnabled?'On':'Off';$('h-rdx').className='v'+(s.policy&&s.policy.redactionEnabled?' on':' off');
  $('h-mod').textContent=s.policy?s.policy.mode:'\u2014';$('h-ver').textContent='v'+s.version;
}

async function goAct(){
  var ev=await fj('/activity?limit=40');
  if(!ev||!ev.length){$('act-list').innerHTML='<div class="empty">No activity yet</div>';return}
  $('act-list').innerHTML=ev.map(function(e){
    var a=e.action||e.event||e.type||'event';
    var lb=a==='block'||e.blocked?'Blocked':a==='warn'?'Warned':(e.piiCount||e.redacted||a==='redacted')?'Redacted':a;
    var f=e.file||e.path||'',det=f?f.split('/').pop():'';
    if(e.piiCount)det+=' \xb7 '+e.piiCount+' PII';
    return'<div class="card-r"><span class="k"><span class="tag">'+esc(lb)+'</span> <span style="margin-left:6px;color:var(--sub)">'+esc(det)+'</span></span><span class="v">'+ago(e.time||e.ts)+'</span></div>'
  }).join('')
}

async function goVault(){
  var v=await fj('/vault');if(!v||!v.accessible){$('v-bars').innerHTML='<div class="empty">Vault not available</div>';return}
  $('v-total').textContent=v.totalMappings;
  if(v.byType&&Object.keys(v.byType).length){var mx=Math.max.apply(null,Object.values(v.byType));
    $('v-bars').innerHTML=Object.entries(v.byType).sort(function(a,b){return b[1]-a[1]}).map(function(kv){
      return'<div class="card-r"><span class="k">'+esc(kv[0].toLowerCase().replace(/_/g,' '))+'</span><span class="v on">'+kv[1]+' protected</span></div>'
    }).join('')}
}

async function goModel(){
  var m=await fj('/model');if(!m){$('m-status').innerHTML='<div class="card-r"><span class="k">Ollama</span><span class="v off">Offline</span></div>';$('m-models').innerHTML='';return}
  if(!m.ollama){
    $('m-status').innerHTML='<div class="card-r"><span class="k">Status</span><span class="v off">Not running</span></div><div style="padding:8px 14px"><button class="btn btn-p" onclick="launchOllama()">Launch Ollama</button> <span style="font-size:10px;color:var(--dim);margin-left:6px">or install from ollama.com</span></div>';
    $('m-models').innerHTML='';
  } else {
    $('m-status').innerHTML='<div class="card-r"><span class="k">Status</span><span class="v on">Running</span></div><div class="card-r"><span class="k">pawsoff-detect</span><span class="v '+(m.modelLoaded?'on':'off')+'">'+(m.modelLoaded?'Loaded':'Not loaded')+'</span></div>';
    if(m.models&&m.models.length){
      $('m-models').innerHTML=m.models.map(function(x){
        return'<div class="card-r"><span class="k" style="font-family:\\'SF Mono\\',monospace;font-size:10.5px">'+esc(x.name)+'</span><span class="v">'+esc(x.size)+'</span></div>'
      }).join('')
    } else {
      $('m-models').innerHTML='<div class="empty">No models installed</div>'
    }
  }
}

async function goSetup(){
  var s=await fj('/settings');if(!s)return;
  $('s-file').textContent=s.policy.file?s.policy.file.split('/').pop():'None';
  $('s-rules').textContent=s.policy.ruleCount;
  $('s-redact').textContent=s.redaction.enabled?'On':'Off';$('s-redact').className='v'+(s.redaction.enabled?' on':' off');
  $('s-mode').textContent=s.redaction.mode;
  $('s-lm').textContent=s.redaction.localModel||'None';$('s-lm').className='v'+(s.redaction.localModel?' on':' off');
  $('s-home').textContent=s.paths.home;$('s-home').title=s.paths.home;
  $('s-root').textContent=s.paths.root;$('s-root').title=s.paths.root;
}

function go(){({home:goHome,activity:goAct,vault:goVault,model:goModel,setup:goSetup})[cur]()}

window.togGW=async function(){var s=await fj('/status');await fj(s&&s.gateway.running?'/gateway/stop':'/gateway/start','POST');setTimeout(goHome,500)};
window.togPX=async function(){var s=await fj('/status');await fj(s&&s.proxy.running?'/proxy/stop':'/proxy/start','POST');setTimeout(goHome,500)};
window.addCV=function(){var l=$('cv-l').value.trim(),p=$('cv-p').value.trim();if(!l||!p)return;
  alert('Add to your policy under redact.custom:\\n\\n- label: '+l.toUpperCase()+'\\n  pattern: "'+p+'"');$('cv-l').value='';$('cv-p').value=''};
window.launchOllama=function(){window.open('https://ollama.com','_blank')};
window.pullM=function(){var n=$('pull-name').value.trim();if(!n)return;$('pull-status').innerHTML='<div style="padding:4px 0;font-size:11px;color:var(--sub)">Run in terminal: <strong>ollama pull '+esc(n)+'</strong></div>';$('pull-name').value=''};
window.clearData=function(type){
  var msgs={session:'Clear current session data?',vault:'Reset all vault mappings? Stand-ins will be reassigned.',all:'Delete ALL local PawsOff data? This cannot be undone.'};
  if(!confirm(msgs[type]||'Are you sure?'))return;
  fj('/clear','POST',{type:type}).then(function(){goHome();goSetup()})};

goHome();setInterval(function(){if(cur==='home')goHome()},2000);
</script>
</body>
</html>`;
}

module.exports = { menubarPage };
