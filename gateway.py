"""Aurora Gateway stage 1: a single-owner UDP relay and read-only viewer."""
import argparse,hashlib,ipaddress,json,math,operator,os,re,secrets,select,socket,sqlite3,threading,time
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from functools import reduce
from urllib.parse import urlsplit
DIR_C='client_to_machine'; DIR_M='machine_to_client'
def xor(data):return reduce(operator.xor,data,0)
def valid_frame(data):
 return 4<=len(data)<=65535 and int.from_bytes(data[:2],'little')+2==len(data) and xor(data)==0
def frame(op,payload=b''):
 b=bytearray((len(payload)+2).to_bytes(2,'little')+bytes((0,op))+payload);b[2]=xor(b);return bytes(b)
def rewrite(data,edits):
 b=bytearray(data)
 for start,end,value in edits:
  assert len(value)==end-start;b[start:end]=value
 b[2]=0;b[2]=xor(b);return bytes(b)
def ipfield(ip):return str(ipaddress.IPv4Address(ip)).encode().ljust(16,b'\0')
def parseip(data):
 try:return str(ipaddress.IPv4Address(data.split(b'\0',1)[0].decode('ascii')))
 except (ValueError,UnicodeDecodeError):return None
def uuidfield(data):
 try:
  s=data.rstrip(b'\0').decode('ascii')
  if re.fullmatch(r'\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}',s):return s.lower()
 except UnicodeDecodeError:pass
 return None
class Journal:
 def __init__(self,path):
  path=Path(path);self.path=path;path.parent.mkdir(parents=True,exist_ok=True)
  self.lock=threading.RLock()
  self.db=sqlite3.connect(path,check_same_thread=False)
  self.db.execute('pragma journal_mode=WAL');self.db.execute('pragma synchronous=FULL')
  self.db.execute('create table if not exists events(id integer primary key, ts real not null, direction text not null,opcode integer,raw blob not null,forwarded blob,action text not null)')
  self.db.execute('create table if not exists archives(digest text primary key, imported_at real not null, event_count integer not null)')
  self.db.commit()
  if os.name!='nt':os.chmod(path,0o600)
 def record(self,ts,direction,raw,forwarded,action):
  with self.lock:
   self.db.execute('insert into events(ts,direction,opcode,raw,forwarded,action) values(?,?,?,?,?,?)',(ts,direction,raw[3] if len(raw)>3 else None,raw,forwarded,action))
   self.db.commit()
 def import_archive(self,digest,events):
  with self.lock:
   with self.db:
    if self.db.execute('select 1 from archives where digest=?',(digest,)).fetchone():return
    self.db.executemany('insert into events(ts,direction,opcode,raw,forwarded,action) values(?,?,?,?,?,?)',[(ts,direction,raw[3],raw,None,'archive') for ts,direction,raw in events])
    self.db.execute('insert into archives values(?,?,?)',(digest,time.time(),len(events)))
 def count(self):
  with self.lock:return self.db.execute('select count(*) from events').fetchone()[0]
 def close(self):
  with self.lock:self.db.close()
class CalibrationGuard:
 """Fail closed: command 0x2C requires physical confirmation + fresh idle/no-hoop evidence."""
 READ_MAX_AGE=3.0
 ARM_MAX_AGE=30.0
 def __init__(self,path=None):
  self.path=Path(path) if path else None
  self.session=None
  self.last_decision="not_armed"
  self.reset_readings()
 def reset_readings(self):
  self.pending={}
  self.readings={}
 def revoke(self):
  if self.path:
   try:self.path.unlink(missing_ok=True)
   except OSError:pass # denial remains enforced by invalidated readings/session
 def selected(self):
  self.session=secrets.token_hex(16)
  self.reset_readings();self.revoke()
  self.last_decision="not_armed"
 def request(self,data,ts):
  op=data[3]
  if op==0x18 and len(data)==4:
   self.pending["hoop"]=ts;self.readings.pop("hoop",None)
  elif op==0x1e and len(data)==5 and data[4]==4:
   self.pending["status"]=ts;self.readings.pop("status",None)
  elif (op in (0x12,0x2a) and len(data)==4):pass
  else:
   self.reset_readings();self.revoke()
 def response(self,data,ts):
  op=data[3]
  if op==0x19 and len(data)==8:
   key="hoop";value=int.from_bytes(data[4:8],"little")
  elif op==0x1f and len(data)==5:
   key="status";value=data[4]
  elif op in (0x13,0x2b):return
  else:
   self.reset_readings();self.revoke();return
  sent=self.pending.pop(key,None)
  if sent is not None and 0<=ts-sent<=self.READ_MAX_AGE:
   self.readings[key]=(value,sent,ts)
  else:self.readings.pop(key,None)
  # Nonzero status/hoop never authorizes a command, even if a stale packet.
  if value!=0:self.revoke()
 def arm_is_current(self,ts):
  if not self.path or not self.session:return False
  try:
   a=json.loads(self.path.read_text());issued=a.get("issued_at")
   return a.get("session")==self.session and a.get("confirmed_removed") is True and a.get("confirmed_foot_raised") is True and a.get("confirmed_needle_up") is True and isinstance(issued,(int,float)) and math.isfinite(issued) and 0<=ts-issued<=self.ARM_MAX_AGE
  except (OSError,ValueError,TypeError):return False
 def authorize(self,data,ts):
  def deny(reason):
   self.last_decision=reason
   return False
  if len(data)!=4:return deny("calibration_bad_frame")
  if not self.path or not self.session:return deny("calibration_not_armed")
  try:
   if not self.path.is_file():return deny("calibration_not_armed")
   a=json.loads(self.path.read_text())
   issued=a.get("issued_at")
   if a.get("session")!=self.session or (a.get("confirmed_removed") is not True or a.get("confirmed_foot_raised") is not True or a.get("confirmed_needle_up") is not True) or not isinstance(issued,(int,float)) or not math.isfinite(issued) or not 0<=ts-issued<=self.ARM_MAX_AGE:
    self.revoke();return deny("calibration_confirmation_invalid")
  except (OSError,ValueError,TypeError):
   return deny("calibration_confirmation_invalid")
  for key in ("hoop","status"):
   value,sent,seen=self.readings.get(key,(None,-1.,-1.))
   if value!=0 or not issued<=sent<=seen<=ts or ts-seen>self.READ_MAX_AGE:
    return deny("calibration_unsafe_"+key)
  # A single authorization, consumed BEFORE forwarding. If removal fails, block.
  try:self.path.unlink()
  except OSError:return deny("calibration_arm_consume_failed")
  self.reset_readings();self.last_decision="calibration_forwarded"
  return True
 def snapshot(self):
  return {"session":self.session,"last_decision":self.last_decision,"explicit_removal_confirmation_required":True,"explicit_raised_foot_confirmation_required":True,"explicit_needle_up_confirmation_required":True,"freshness_seconds":self.READ_MAX_AGE,"arm_ttl_seconds":self.ARM_MAX_AGE}
class Relay:
 def __init__(self,allowed,peer,advertise,back_ip,journal,monitor,arm_path=None,discovery_only=False,connection_only=False,armed_calibration=False,settings_payload=None):
  self.allowed=frozenset(allowed);self.peer=peer;self.advertise=advertise;self.back_ip=back_ip;self.journal=journal;self.monitor=monitor
  self.owner=None;self.pending=None;self.lock=threading.RLock();self.observation_errors=0;self.guard=CalibrationGuard(arm_path);self.discovery_only=discovery_only;self.connection_only=connection_only;self.armed_calibration=armed_calibration;self.settings_payload=settings_payload
 def _finish(self,ts,direction,data,out,action):
  self.journal.record(ts,direction,data,out,action)
  if action=='forward':
   try:self.monitor.observe(direction,data,ts)
   except Exception:self.observation_errors+=1
  return out
 def from_client(self,addr,data,ts):
  with self.lock:
   if addr not in self.allowed:return None
   end=lambda out,action:self._finish(ts,DIR_C,data,out,action)
   if not valid_frame(data):return end(None,'invalid')
   if self.discovery_only and not (len(data)==61 and data[3:5]==bytes([0,0])):return end(None,'discovery_only')
   settings_allowed=(data[3]==0x26 and len(data)==6 and self.settings_payload is not None and data[4:]==self.settings_payload)
   if self.connection_only and not (settings_allowed or data[3]==0 or (self.armed_calibration and data[3]==0x2c) or (len(data)==4 and data[3] in (0x12,0x18,0x2a)) or (len(data)==5 and data[3:5]==bytes([0x1e,4]))):return end(None,'connection_only')
   if data[3]==0:
    if len(data)!=61 or data[4] not in (0,1) or parseip(data[5:21])!=addr[0]:return end(None,'bad_connection')
    token=uuidfield(data[21:61])
    if not token:return end(None,'bad_connection')
    key=(addr,token)
    if self.owner is not None and key!=self.owner:return end(None,'controller_busy')
    if self.pending and ts-self.pending['ts']<=8 and key!=self.pending['key']:return end(None,'pending_busy')
    forwarded=rewrite(data,[(5,21,ipfield(self.back_ip))])
    self.pending={'key':key,'original':data,'forwarded':forwarded,'flag':data[4],'ts':ts}
    return end(forwarded,'forward')
   if not self.owner or self.owner[0]!=addr:return end(None,'no_controller')
   if data[3]==0x2c:
    if not self.guard.authorize(data,ts):return end(None,self.guard.last_decision)
   else:self.guard.request(data,ts)
   return end(data,'forward')
 def from_machine(self,addr,data,ts):
  with self.lock:
   if addr!=self.peer:return None
   end=lambda out,action:self._finish(ts,DIR_M,data,out,action)
   if not valid_frame(data):return end(None,'invalid')
   if data[3]==1:
    p=self.pending
    if not p or ts-p['ts']>8 or len(data)!=179:return end(None,'unmatched_reply')
    if data[5:61]!=p['forwarded'][5:61] or parseip(data[61:77])!=self.peer[0]:return end(None,'unmatched_reply')
    status=data[4]
    if (p['flag']==0 and status!=1) or (p['flag']==1 and status not in (0,2)):return end(None,'unexpected_status')
    if p['flag']==1:
     self.owner=p['key'];self.guard.selected()
    forwarded=rewrite(data,[(5,61,p['original'][5:61]),(61,77,ipfield(self.advertise))])
    self.pending=None
    return (p['key'][0],end(forwarded,'forward'))
   if not self.owner:return end(None,'no_controller')
   self.guard.response(data,ts)
   return (self.owner[0],end(data,'forward'))
def calibration_preflight(relay,front,back,addr,data,ts):
 # Only an actual selected client's request plus a fresh physical arm can reach this path.
 if not relay.armed_calibration or not valid_frame(data) or data!=frame(0x2c):return
 with relay.lock:
  if not relay.owner or relay.owner[0]!=addr or not relay.guard.arm_is_current(ts):return
  relay.guard.reset_readings()
  for request,expected,key in [(frame(0x1e,bytes([4])),0x1f,"status"),(frame(0x18),0x19,"hoop")]:
   now=time.time();relay.guard.request(request,now)
   relay.journal.record(now,DIR_C,request,request,'safety_probe_sent')
   back.sendto(request,relay.peer);deadline=time.monotonic()+1.3;ok=False
   while time.monotonic()<deadline:
    readable,_,_=select.select([back],[],[],max(0,deadline-time.monotonic()))
    if not readable:break
    response,source=back.recvfrom(65535)
    if source!=relay.peer or not valid_frame(response):continue
    now=time.time()
    if response[3]==expected:
     relay.journal.record(now,DIR_M,response,None,'safety_probe_reply')
     relay.guard.response(response,now)
     try:relay.monitor.observe(DIR_M,response,now)
     except Exception:relay.observation_errors+=1
     ok=relay.guard.readings.get(key,(None,))[0]==0
     break
    # Keep unrelated machine messages intact. Any unsafe state cancels the arm.
    other=relay.from_machine(source,response,now)
    if other:front.sendto(other[1],other[0])
    if not relay.guard.arm_is_current(now):break
   if not ok or not relay.guard.arm_is_current(time.time()):
    relay.guard.reset_readings();relay.guard.revoke();return
def run_relay(relay,front,back,stop):
 while not stop.is_set():
  readable,_,_=select.select([front,back],[],[],.2)
  for sock in readable:
   try:data,addr=sock.recvfrom(65535)
   except OSError:
    if stop.is_set():return
    raise
   ts=time.time()
   if sock is front:
    calibration_preflight(relay,front,back,addr,data,ts)
    out=relay.from_client(addr,data,time.time())
    if out is not None:back.sendto(out,relay.peer)
   else:
    out=relay.from_machine(addr,data,ts)
    if out is not None:front.sendto(out[1],out[0])
def protocol_snapshot(path):
 """Read-only journal view. Never returns raw identifiers or file bytes."""
 path=Path(path)
 if not path.exists():return {"total":0,"counts":[],"recent":[],"settings":[]}
 with sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=2) as c:
  total=c.execute("select count(*) from events").fetchone()[0]
  counts=[{"direction":d,"opcode":f"0x{op:02X}" if op is not None else None,"action":a,"count":n} for d,op,a,n in c.execute("select direction,opcode,action,count(*) from events group by direction,opcode,action order by count(*) desc")]
  rows=c.execute("select id,ts,direction,opcode,length(raw),action from events order by id desc limit 100").fetchall()
  recent=[{"id":i,"timestamp":ts,"direction":d,"opcode":f"0x{op:02X}" if op is not None else None,"bytes":n,"action":a} for i,ts,d,op,n,a in rows]
  settings=[]
  for i,ts,raw,a in c.execute("select id,ts,raw,action from events where direction=? and opcode=38 and length(raw)=6 order by id desc limit 40",(DIR_C,)):
   nxt=c.execute("select direction,opcode,ts,action from events where id>? and opcode in (38,39) order by id limit 1",(i,)).fetchone()
   ack=bool(nxt and nxt[0]==DIR_M and nxt[1]==39 and 0<=nxt[2]-ts<=5 and nxt[3] in ("forward","archive") and a in ("forward","archive"))
   settings.append({"id":i,"timestamp":ts,"payload":raw[4:].hex(),"auto_trim":bool(raw[4]&2),"threshold_mm":raw[5],"ack_observed":ack,"action":a})
 return {"total":total,"counts":counts,"recent":recent,"settings":settings}
class State:
 def __init__(self,relay,monitor,mode,journal,lock=None):
  self.relay=relay;self.monitor=monitor;self.mode=mode;self.journal=journal
  self.lock=lock or (relay.lock if relay else threading.RLock())
 def status(self):
  with self.lock:
   try:discovery=json.loads(self.journal.path.with_name('discovery.json').read_text())
   except (OSError,ValueError):discovery=None
   return {'mode':self.mode,'discovery':discovery,'live_relay':self.mode=='live','controller_selected':bool(self.relay and self.relay.owner),'journal_events':self.journal.count(),'observation_errors':self.relay.observation_errors if self.relay else 0,'calibration_safety':self.relay.guard.snapshot() if self.relay else None,'discovery_only':bool(self.relay and self.relay.discovery_only),'connection_only':bool(self.relay and self.relay.connection_only),'monitor':self.monitor.snapshot()}
 def design(self):
  with self.lock:return self.monitor.design()
def make_state(relay,monitor,mode,journal):return State(relay,monitor,mode,journal)
def serve_http(host,port,state):
 if not ipaddress.ip_address(host).is_loopback:raise ValueError('HTTP must bind loopback')
 class Handler(BaseHTTPRequestHandler):
  def log_message(self,*a):pass
  def respond(self,code,content,ctype):
   self.send_response(code);self.send_header('Content-Type',ctype);self.send_header('Content-Length',str(len(content)))
   self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff')
   self.send_header('Content-Security-Policy',"default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
   self.end_headers();self.wfile.write(content)
  def json(self,data,code=200):self.respond(code,json.dumps(data,ensure_ascii=False,separators=(',',':')).encode(),'application/json; charset=utf-8')
  def do_GET(self):
   # Prevent hostile websites using DNS rebinding to access local private designs.
   host=self.headers.get('Host','').lower()
   if host not in (f'127.0.0.1:{self.server.server_port}',f'localhost:{self.server.server_port}'):
    return self.json({'error':'invalid host'},403)
   path=urlsplit(self.path).path
   if path=='/health':self.json({'ok':True,'mode':state.mode,'live_relay':state.mode=='live'})
   elif path=='/api/status':self.json(state.status())
   elif path=='/api/design':self.json(state.design())
   elif path=='/api/protocol':
    source='phone-test.sqlite3' if urlsplit(self.path).query=='source=phone' else state.journal.path.name
    self.json(protocol_snapshot(state.journal.path.with_name(source)))
   elif path=='/protocol':
    try:self.respond(200,Path(__file__).with_name('protocol.html').read_bytes(),'text/html; charset=utf-8')
    except OSError:self.json({'error':'viewer unavailable'},503)
   elif path=='/':
    try:self.respond(200,Path(__file__).with_name('viewer.html').read_bytes(),'text/html; charset=utf-8')
    except OSError:self.json({'error':'viewer unavailable'},503)
   else:self.json({'error':'not found'},404)
  def do_POST(self):self.json({'error':'read only'},405)
  do_PUT=do_POST;do_DELETE=do_POST;do_PATCH=do_POST
 return ThreadingHTTPServer((host,port),Handler)
def replay(monitor,path,journal=None):
 raw=Path(path).read_bytes(); events=[]
 for line in raw.decode('utf-8-sig').splitlines():
  if not line.strip():continue
  event=json.loads(line); direction=event['direction'];data=bytes.fromhex(event['data_hex'])
  if direction not in (DIR_C,DIR_M) or not valid_frame(data):continue
  ts=float(event['timestamp']);monitor.observe(direction,data,ts);events.append((ts,direction,data))
 if journal is not None:journal.import_archive(hashlib.sha256(raw).hexdigest(),events)
 return len(events)
def main():
 ap=argparse.ArgumentParser(description=__doc__)
 ap.add_argument('--journal',required=True,type=Path)
 ap.add_argument('--replay',type=Path,help='archive mode only, no UDP sockets')
 ap.add_argument('--http-port',type=int,default=8766)
 ap.add_argument('--settings-sync',choices=('d906','db06'),help='Only exact previously observed and operator-approved setup payload');ap.add_argument('--armed-calibration',action='store_true');ap.add_argument('--connection-only',action='store_true');ap.add_argument('--discovery-only',action='store_true');ap.add_argument('--proxy',action='store_true');ap.add_argument('--confirm-isolated',action='store_true')
 ap.add_argument('--front-bind',default='0.0.0.0');ap.add_argument('--advertise')
 ap.add_argument('--back-bind');ap.add_argument('--peer');ap.add_argument('--allow-client',action='append',default=[])
 args=ap.parse_args()
 if args.proxy:
  if not args.confirm_isolated or args.replay or not all((args.advertise,args.back_bind,args.peer,args.allow_client)):ap.error('proxy requires explicit isolated-network configuration; replay cannot send')
  adv,bk,peer=map(ipaddress.IPv4Address,(args.advertise,args.back_bind,args.peer))
  if adv==peer or bk==peer or (ipaddress.IPv4Network(str(adv)+'/24',strict=False)==ipaddress.IPv4Network(str(peer)+'/24',strict=False)):ap.error('machine must be on a distinct isolated subnet')
  if any(not ipaddress.IPv4Address(c).is_private or ipaddress.IPv4Address(c)==peer for c in args.allow_client):ap.error('client must be an authorized private endpoint')
 from monitor import Monitor
 mon=Monitor();j=Journal(args.journal);relay=None;mode='idle';front=back=None;stop=threading.Event()
 if args.replay:
  print('Archive replay events:',replay(mon,args.replay,j),flush=True);mode='archive'
 if args.proxy:
  front=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);back=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
  front.bind((args.front_bind,8888));back.bind((args.back_bind,8889))
  relay=Relay({(x,8889) for x in args.allow_client},(args.peer,8888),args.advertise,args.back_bind,j,mon,arm_path=args.journal.with_suffix('.calibration-arm.json'),discovery_only=args.discovery_only,connection_only=args.connection_only,armed_calibration=args.armed_calibration,settings_payload=bytes.fromhex(args.settings_sync) if args.settings_sync else None)
  mode='live'
 state=make_state(relay,mon,mode,j);http=serve_http('127.0.0.1',args.http_port,state)
 print('Aurora Gateway',mode,'HTTP loopback',args.http_port,flush=True)
 if relay:
  def work():
   try:run_relay(relay,front,back,stop)
   except Exception:
    import traceback;traceback.print_exc();os._exit(1)
  thread=threading.Thread(target=work,daemon=True);thread.start()
 try:http.serve_forever()
 finally:
  stop.set();http.server_close()
  if relay:thread.join(2);front.close();back.close()
  j.close()
if __name__=='__main__':main()

