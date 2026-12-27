"""Event-driven read-only Aurora discovery. No selection, calibration or upload."""
import argparse,errno,ipaddress,json,os,re,socket,subprocess,tempfile,time,uuid
from pathlib import Path
from gateway import frame,valid_frame,ipfield,parseip,Journal
def lease_event(event,mac,interface,network):
 if event.get('_SYSTEMD_UNIT')!='aurora-dhcp.service':return None
 match=re.search(r'(?:^|\s)DHCPACK\(([^)]+)\)\s+(\d+\.\d+\.\d+\.\d+)\s+((?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})(?:\s|$)',str(event.get('MESSAGE','')))
 if not match or match[1]!=interface or match[3].lower()!=mac.lower():return None
 try:
  addr=ipaddress.IPv4Address(match[2]);net=ipaddress.IPv4Network(network)
  if addr not in net or addr in (net.network_address,net.broadcast_address):return None
  ts=int(event['__REALTIME_TIMESTAMP'])/1e6
  return {'ip':str(addr),'lease_at':ts}
 except (ValueError,TypeError,KeyError):return None
def verify_reply(request,response,ip,mac):
 if not valid_frame(response) or len(response)!=179 or response[3]!=1 or response[4]!=1 or response[5:61]!=request[5:61] or parseip(response[61:77])!=ip:return False
 try:return response[77:94].decode('ascii').lower()==mac.lower()
 except UnicodeDecodeError:return False
def discover(bind_ip,ip,mac,client_port=8889,peer_port=8888,timeout=3,journal=None,identity=None):
 target=(ip,peer_port)
 with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
  try:sock.bind((bind_ip,client_port))
  except OSError as exc:
   if exc.errno==errno.EADDRINUSE:return {'state':'port_busy'}
   return {'state':'bind_failed','error_code':exc.errno}
  uid=identity or ('{'+str(uuid.uuid4())+'}')
  q=frame(0,bytes([0])+ipfield(bind_ip)+uid.encode().ljust(40,b'\0'))
  assert len(q)==61 and q[3:5]==b'\0\0'
  if journal:journal.record(time.time(),'client_to_machine',q,q,'discovery_sent')
  try:
   sock.sendto(q,target);deadline=time.monotonic()+timeout
   while time.monotonic()<deadline:
    sock.settimeout(max(.01,deadline-time.monotonic()))
    r,source=sock.recvfrom(1024)
    if source!=target:continue
    ok=verify_reply(q,r,ip,mac)
    if journal:journal.record(time.time(),'machine_to_client',r,None,'discovery_verified' if ok else 'discovery_unmatched')
    if ok:return {'state':'discovered','verified_at':time.time()}
  except socket.timeout:pass
  except OSError as exc:return {'state':'probe_error','error_code':exc.errno}
  return {'state':'lease_only','reason':'no matching UDP response'}
def write_state(path,data):
 path=Path(path);fd,tmp=tempfile.mkstemp(prefix='discovery-',dir=path.parent)
 try:
  with os.fdopen(fd,'w',encoding='utf-8') as f:json.dump(data,f)
  os.chmod(tmp,0o600);os.replace(tmp,path)
 finally:
  if os.path.exists(tmp):os.unlink(tmp)
def watch(config,state,journal_path):
 mac=config['mac'];iface=config['interface'];network=config['network'];bind_ip=config['bind_ip']
 state=Path(state);last=0
 try:last=float(json.loads(state.read_text()).get('lease_at',0))
 except (OSError,ValueError,TypeError):pass
 identity=state.parent/'discovery-identity'
 if not identity.exists():
  identity.write_text('{'+str(uuid.uuid4())+'}');os.chmod(identity,0o600)
 uid=identity.read_text().strip()
 journal=Journal(journal_path)
 # Only the dedicated Aurora DHCP unit is read; no polling or scanning LAN.
 def handle(e):
  nonlocal last
  if not e or e['lease_at']<=last or not 0<=time.time()-e['lease_at']<=300:return
  last=e['lease_at'];result=dict(e,state='lease_seen',checked_at=time.time())
  write_state(state,result)
  result.update(discover(bind_ip,e['ip'],mac,journal=journal,identity=uid));result['checked_at']=time.time()
  write_state(state,result)
  print('Aurora lease',result['ip'],result['state'],flush=True)
 start=time.time()
 cmd=['journalctl','--unit=aurora-dhcp.service','--since=-5min','--output=json','--no-pager']
 # On startup recover only the most recent matching lease, not every historical ACK.
 recent=subprocess.run(cmd,capture_output=True,text=True,encoding='utf-8',check=True)
 latest=None
 for line in recent.stdout.splitlines():
  try:e=lease_event(json.loads(line),mac,iface,network)
  except (ValueError,TypeError):continue
  if e and (latest is None or e['lease_at']>latest['lease_at']):latest=e
 handle(latest)
 cmd=['journalctl','--unit=aurora-dhcp.service','--since=@'+str(int(start)),'--follow','--output=json','--no-pager']
 proc=subprocess.Popen(cmd,stdout=subprocess.PIPE,text=True,encoding='utf-8',errors='replace')
 try:
  for line in proc.stdout:
   try:e=lease_event(json.loads(line),mac,iface,network)
   except (ValueError,TypeError):continue
   handle(e)
 finally:
  proc.terminate();proc.wait(timeout=5);journal.close()
 raise SystemExit('journal stream ended')
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--config',required=True,type=Path);ap.add_argument('--state',required=True,type=Path);ap.add_argument('--journal',required=True,type=Path);a=ap.parse_args()
 watch(json.loads(a.config.read_text()),a.state,a.journal)
if __name__=='__main__':main()

