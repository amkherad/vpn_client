import { UIService } from './bindings/vpn_client/index.js';

const form=document.querySelector('#connectionForm');
let authMethod='password';
let activePage='home';
let lastLogID=0;
let loadingLogs=false;
document.querySelectorAll('.tab').forEach(tab=>tab.addEventListener('click',()=>{
  authMethod=tab.dataset.auth;
  document.querySelectorAll('.tab').forEach(item=>item.classList.toggle('active',item===tab));
  document.querySelector('#passwordField').hidden=authMethod!=='password';
  document.querySelector('#keyField').hidden=authMethod!=='private_key';
}));

function render(state){
  const names={idle:'Idle',connecting:'Connecting',connected:'Connected',disconnecting:'Disconnecting',failed:'Unavailable'};
  document.querySelector('#statusText').textContent=names[state.state]||state.state;
  document.querySelector('#stateTitle').textContent=names[state.state]||state.state;
  document.querySelector('#stateMessage').textContent=state.message;
  document.querySelector('#proxyAddress').textContent=state.proxy_address||'Not active';
  document.querySelector('#status').className=`status ${state.state}`;
  document.querySelector('#pulse').className=`pulse ${state.state}`;
  document.querySelector('#connectButton').disabled=['connecting','connected','disconnecting'].includes(state.state);
  document.querySelector('#disconnectButton').disabled=!['connected','connecting','disconnecting'].includes(state.state);
}

async function refresh(){try{render(await UIService.GetState())}catch{document.querySelector('#statusText').textContent='Offline'}}

async function loadLogs(reset=false){
  if(loadingLogs)return;
  loadingLogs=true;
  const list=document.querySelector('#logList');
  try{
    if(reset){lastLogID=0;list.replaceChildren()}
    const entries=await UIService.GetLogs(lastLogID);
    if(entries.length&&entries[0].id<=lastLogID){list.replaceChildren();lastLogID=0}
    for(const entry of entries){
      const row=document.createElement('div');
      row.className=`log-entry level-${entry.level.toLowerCase()}`;
      const time=document.createElement('time');
      time.className='log-time';time.dateTime=entry.timestamp;time.title=entry.timestamp;
      time.textContent=new Date(entry.timestamp).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false});
      const level=document.createElement('span');level.className='log-level';level.textContent=entry.level;
      const component=document.createElement('span');component.className='log-component';component.textContent=entry.component;
      const message=document.createElement('span');message.className='log-message';message.textContent=entry.message;
      row.append(time,level,component,message);list.append(row);lastLogID=Math.max(lastLogID,entry.id);
    }
    while(list.children.length>300)list.firstElementChild.remove();
    document.querySelector('#emptyLogs').classList.toggle('visible',list.children.length===0);
    document.querySelector('#logCount').textContent=list.children.length?`${list.children.length} recent entries`:'Waiting for events';
    if(entries.length&&activePage==='logs')list.scrollTop=list.scrollHeight;
  }catch(error){document.querySelector('#logCount').textContent=`Could not load logs: ${String(error)}`}
  finally{loadingLogs=false}
}

async function loadLogSettings(){
  try{
    const settings=await UIService.GetLogSettings();
    document.querySelector('#logCapacity').value=String(settings.capacity);
    document.querySelector('#retentionSummary').textContent=`${settings.count} of ${settings.capacity} entries currently retained in memory.`;
  }catch(error){document.querySelector('#retentionSummary').textContent=`Could not load log settings: ${String(error)}`}
}

document.querySelectorAll('.nav-button').forEach(button=>button.addEventListener('click',async()=>{
  activePage=button.dataset.page;
  document.querySelectorAll('.nav-button').forEach(item=>item.classList.toggle('active',item===button));
  document.querySelectorAll('.page').forEach(page=>page.hidden=page.id!==`page-${activePage}`);
  document.querySelector('#pageTitle').textContent=button.title;
  if(activePage==='logs')await loadLogs(true);
  if(activePage==='settings')await loadLogSettings();
}));

document.querySelector('#clearLogs').addEventListener('click',async()=>{
  await UIService.ClearLogs();
  await loadLogs(true);
  await loadLogSettings();
});

document.querySelector('#logSettingsForm').addEventListener('submit',async event=>{
  event.preventDefault();
  const capacity=Number(new FormData(event.currentTarget).get('capacity'));
  const settings=await UIService.SetLogCapacity(capacity);
  document.querySelector('#retentionSummary').textContent=`${settings.count} of ${settings.capacity} entries currently retained in memory.`;
});
form.addEventListener('submit',async event=>{
  event.preventDefault();
  const data=new FormData(form);
  const config={host:data.get('host'),port:String(data.get('port')),username:data.get('username'),auth_method:authMethod};
  if(authMethod==='password')config.password=data.get('password');else config.private_key=data.get('private_key');
  document.querySelector('#connectButton').disabled=true;
  try{render(await UIService.Connect(config))}catch(error){
    render({state:'failed',message:String(error),proxy_address:'',implementation:'SSH and HTTP proxy are not implemented yet.'});
  }finally{form.elements.password.value='';form.elements.private_key.value='';}
});
document.querySelector('#disconnectButton').addEventListener('click',async()=>{
  try{render(await UIService.Disconnect())}catch(error){document.querySelector('#stateMessage').textContent=String(error)}
});
refresh();
setInterval(()=>{if(activePage==='logs')loadLogs()},1500);
