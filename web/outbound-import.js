const importParsers = [];

export function registerOutboundImportParser(parser) {
  if (!parser || typeof parser.matches !== 'function' || typeof parser.parse !== 'function') {
    throw new TypeError('Outbound import parsers require matches and parse functions');
  }
  importParsers.push(parser);
}

function decodeBase64URL(value) {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  return atob(normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '='));
}

function parseWireGuard(text) {
  const sections = {};
  let section = '';
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, '').trim();
    const header = line.match(/^\[([^\]]+)\]$/);
    if (header) { section = header[1].toLowerCase(); sections[section] ||= {}; continue; }
    const pair = line.match(/^([^=]+?)\s*=\s*(.*)$/);
    if (pair && section) {
      const key = pair[1].trim().toLowerCase(), value = pair[2].trim();
      sections[section][key] = sections[section][key] ? `${sections[section][key]},${value}` : value;
    }
  }
  const iface = sections.interface, peer = sections.peer;
  if (!iface?.privatekey || !peer?.publickey || !peer?.endpoint) throw new Error('WireGuard import needs Interface PrivateKey and Peer PublicKey and Endpoint values.');
  return {type:'wireguard',name:'Imported WireGuard',settings:{addresses:(iface.address||'10.0.0.2/32').split(','),peerPublicKey:peer.publickey,endpoint:peer.endpoint,privateKey:iface.privatekey,presharedKey:peer.presharedkey||'',allowedIPs:(peer.allowedips||'0.0.0.0/0,::/0').split(','),dns:(iface.dns||'1.1.1.1').split(','),mtu:Number(iface.mtu)||1420,persistentKeepalive:Number(peer.persistentkeepalive)||25}};
}

registerOutboundImportParser({matches:text=>/^\s*\[Interface\]/im.test(text),parse:parseWireGuard});
registerOutboundImportParser({matches:text=>/^\s*<\?xml|^\s*\{/i.test(text),parse:text=>{
  const value=JSON.parse(text),record=value.format==='vpn-client-outbound'?value.outbound:value;
  if (value.format==='vpn-client-outbound' && value.version!==1) throw new Error(`Unsupported VPN Client import version: ${value.version}`);
  if (!record || !['ssh','wireguard','openvpn','shadowsocks','ikev2','vless_reality'].includes(record.type)) throw new Error('JSON must contain one supported outbound profile.');
  const settings=record.settings||Object.fromEntries(Object.entries(record).filter(([key])=>!['format','version','type','name','secrets'].includes(key)));
  return {type:record.type,name:record.name||`Imported ${record.type}`,settings,secrets:record.secrets||{}};
}});
function parseOpenVPN(text) {
  const directives=[],blocks=[];let current=null,body=[];
  for(const line of text.split(/\r?\n/)){
    if(current){if(line.trim().toLowerCase()===`</${current}>`){blocks.push({name:current,value:body.join('\n')});current=null;body=[]}else body.push(line);continue}
    const block=line.trim().match(/^<([a-z][a-z0-9_-]*)>$/i);if(block){current=block[1].toLowerCase();body=[];continue}
    const clean=line.trim();if(!clean||clean.startsWith('#')||clean.startsWith(';'))continue;
    const match=clean.match(/^(\S+)(?:\s+(.*))?$/);if(match)directives.push({name:match[1],value:match[2]||''});
  }
  if(current)throw new Error(`OpenVPN inline block <${current}> is missing its closing tag.`);
  return {type:'openvpn',name:'Imported OpenVPN',settings:{directives,blocks}};
}
registerOutboundImportParser({matches:text=>/^\s*client\s*$/im.test(text)&&/(?:\bremote\b|<\/ca>|<\/cert>|<\/key>)/i.test(text),parse:parseOpenVPN});
registerOutboundImportParser({matches:text=>/^vless:\/\//i.test(text),parse:text=>{
  const url=new URL(text.trim()),params=url.searchParams;
  if (params.get('security')!=='reality') throw new Error('Only VLESS / REALITY imports are supported by this parser.');
  return {type:'vless_reality',name:decodeURIComponent(url.hash.slice(1))||'Imported VLESS / REALITY',settings:{host:url.hostname,port:Number(url.port)||443,uuid:decodeURIComponent(url.username),serverName:params.get('sni')||'',publicKey:params.get('pbk')||'',shortID:params.get('sid')||'',fingerprint:params.get('fp')||'chrome',flow:params.get('flow')||'',spiderX:params.get('spx')||''}};
}});
registerOutboundImportParser({matches:text=>/^ss:\/\//i.test(text),parse:text=>{
  const raw=text.trim().slice(5).split('#')[0];let userinfo,server;
  if(raw.includes('@'))[userinfo,server]=raw.split('@',2);else{const decoded=decodeBase64URL(raw);[userinfo,server]=decoded.split('@',2)}
  if(!userinfo||!server)throw new Error('Invalid Shadowsocks URI.');
  if(!userinfo.includes(':'))userinfo=decodeBase64URL(userinfo);
  const [method,...passwordParts]=userinfo.split(':'),password=passwordParts.join(':'),endpoint=new URL(`http://${server}`);
  if(!password||!endpoint.hostname||!endpoint.port)throw new Error('Shadowsocks URI must include method, password, host, and port.');
  return {type:'shadowsocks',name:'Imported Shadowsocks',settings:{host:endpoint.hostname,port:Number(endpoint.port),method,password}};
}});
registerOutboundImportParser({matches:text=>/^ssh:\/\//i.test(text),parse:text=>{
  const url=new URL(text.trim());return {type:'ssh',name:decodeURIComponent(url.hash.slice(1))||'Imported SSH',settings:{host:url.hostname,port:Number(url.port)||22,username:decodeURIComponent(url.username),authMethod:'agent',connectionCount:Number(url.searchParams.get('connections'))||1,healthInterval:Number(url.searchParams.get('healthInterval'))||5}};
}});

export function parseOutboundImport(text) {
  const input=String(text||'').replace(/^\uFEFF/,'').trim();
  if (!input) throw new Error('Import content is empty.');
  const parser=importParsers.find(candidate=>candidate.matches(input));
  if (!parser) throw new Error('Unrecognized outbound format. Import a VPN Client JSON profile, SSH/SS/VLESS URI, WireGuard config, or OpenVPN profile.');
  return parser.parse(input);
}
