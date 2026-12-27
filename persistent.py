"""Persistent Aurora session. Strictly staged read-only gateway; no motion."""
import argparse, collections, ipaddress, json, os, queue, select, socket, subprocess
import threading, time, uuid
from pathlib import Path
from gateway import frame, valid_frame, ipfield, parseip, rewrite, uuidfield, Journal, serve_http
from discovery import lease_event, write_state
from monitor import Monitor

C='client_to_machine'; M='machine_to_client'
READS={frame(0x12):0x13, frame(0x18):0x19,
       frame(0x1e,b'\x04'):0x1f, frame(0x2a):0x2b}
SETTINGS=frame(0x26,bytes.fromhex('db06'))

class Session:
    """Single-threaded protocol state, deterministic mocked tests without network.
    Inputs use monotonic time; journal/state use wall clock in runtime."""
    HEARTBEAT=4.0
    TIMEOUT=2.0
    FRESH=6.0
    OWNER_TTL=30.0
    LEASE_TTL=86400.0
    BACKOFF=(1,3,5,10,20,30)
    def __init__(self, back_ip, peer, mac, advertise, identity, clients,
                 allowed_settings=False, note=None):
        self.back_ip=back_ip; self.peer=(peer,8888); self.mac=mac.lower()
        self.advertise=advertise; self.identity=identity.encode().ljust(40,b'\0')
        assert uuidfield(self.identity)
        self.clients=frozenset((x,8889) for x in clients)
        self.allowed_settings=allowed_settings
        self.note=note or (lambda *a:None)
        self.lease_at=None; self.lease_deadline=0
        self.phase='waiting_dhcp'; self.next_try=0; self.fails=0
        self.pending=None; self.discover_reply=None; self.select_reply=None
        self.verified=None; self.last_heartbeat=None; self.owner=None
        self.probes=collections.deque(); self.next_probe=0
        self.owner_seen=None; self.waiting=collections.deque(maxlen=16)
        self.last_error=None
        self.lock=threading.RLock()
    def on_lease(self, ip, now, wall, lease_at):
        if ip!=self.peer[0] or lease_at>wall+5 or wall-lease_at>self.LEASE_TTL:
            return []
        if self.lease_at is not None and lease_at<=self.lease_at:
            return []
        self.lease_at=lease_at
        self.lease_deadline=now+max(0,self.LEASE_TTL-(wall-lease_at))
        if not self.online(now) and self.pending is None:
            self.phase='lease_seen'; self.next_try=now; self.fails=0
        return self.tick(now)
    def online(self, now):
        return bool(self.phase=='selected' and self.select_reply and self.discover_reply
                    and self.verified is not None and 0<=now-self.verified<=self.FRESH
                    and now<self.lease_deadline)
    def _drop(self, now, reason):
        self.pending=None; self.discover_reply=None; self.select_reply=None
        self.verified=None; self.last_heartbeat=None
        self.owner=None; self.owner_seen=None; self.waiting.clear()
        self.probes.clear();self.next_probe=0
        self.last_error=reason
        delay=self.BACKOFF[min(self.fails,len(self.BACKOFF)-1)]
        self.fails+=1; self.next_try=now+delay
        self.phase='reconnecting' if now<self.lease_deadline else 'waiting_dhcp'
    def _send(self, data, expected, kind, now, client=None):
        assert self.pending is None
        self.pending={'data':data,'expected':expected,'kind':kind,'sent':now,
                      'deadline':now+self.TIMEOUT,'client':client}
        self.note(C,data,data,'persistent_'+kind+'_sent')
        return [('back',self.peer,data)]
    def _handshake(self, flag, now):
        kind='discover' if flag==0 else 'select'
        self.phase='discovering' if flag==0 else 'selecting'
        q=frame(0,bytes([flag])+ipfield(self.back_ip)+self.identity)
        return self._send(q,1,kind,now)
    def _validate_reply(self,p,data):
        if len(data)!=179 or data[3]!=1 or data[5:61]!=p['data'][5:61]:
            return False
        if parseip(data[61:77])!=self.peer[0]:
            return False
        try: same_mac=data[77:94].decode('ascii').lower()==self.mac
        except UnicodeDecodeError:return False
        if not same_mac:return False
        return data[4] in ((1,) if p['kind']=='discover' else (0,2))
    def tick(self, now):
        if self.lease_at is None or now>=self.lease_deadline:
            if self.phase!='waiting_dhcp':self._drop(now,'lease_expired')
            return []
        if self.pending is not None and now>=self.pending['deadline']:
            self._drop(now,self.pending['kind']+'_timeout')
            return []
        if self.phase=='selected' and not self.online(now):
            self._drop(now,'heartbeat_stale');return []
        if self.owner is not None and now-self.owner_seen>=self.OWNER_TTL:
            self.owner=None;self.owner_seen=None;self.waiting.clear()
        if self.pending is not None:return []
        if self.phase!='selected':
            return self._handshake(0,now) if now>=self.next_try else []
        if self.last_heartbeat is None or now-self.last_heartbeat>=self.HEARTBEAT:
            return self._send(frame(0x2a),0x2b,'heartbeat',now)
        while self.waiting:
            received,client,data,expected,kind=self.waiting.popleft()
            if now-received<=3.0 and self.owner is not None and client==self.owner[0]:
                return self._send(data,expected,kind,now,client)
        if not self.probes and now>=self.next_probe:
            self.probes.extend((frame(0x1e,b'\x04'),frame(0x18)))
            self.next_probe=now+15
        if self.probes:
            q=self.probes.popleft()
            return self._send(q,READS[q],'status_probe',now)
        return []
    def setting_allowed(self,addr,data,now):
        return self.allowed_settings and data==SETTINGS
    def on_front(self,addr,data,now):
        if addr not in self.clients:return []
        if self.pending is not None and now>=self.pending['deadline']:
            self._drop(now,self.pending['kind']+'_timeout')
        end=lambda action:self.note(C,data,None,action)
        if not valid_frame(data):
            end('invalid_front');return []
        if not self.online(now):
            end('offline_no_reply');return []
        if data[3]==0:
            if len(data)!=61 or data[4] not in (0,1) or parseip(data[5:21])!=addr[0]:
                end('bad_client_handshake');return []
            token=uuidfield(data[21:61])
            if not token:end('bad_client_handshake');return []
            key=(addr,token)
            if data[4]==0:
                template=self.discover_reply
            else:
                if self.owner is not None and now-self.owner_seen>=self.OWNER_TTL:
                    self.owner=None;self.owner_seen=None;self.waiting.clear()
                if self.owner is not None and key!=self.owner:
                    end('controller_busy');return []
                self.owner=key;self.owner_seen=now
                template=self.select_reply
            reply=rewrite(template,[(5,61,data[5:61]),(61,77,ipfield(self.advertise))])
            self.note(C,data,None,'virtual_discovery' if data[4]==0 else 'virtual_selection')
            self.note(M,template,reply,'virtual_reply_from_verified_machine')
            return [('front',addr,reply)]
        if self.owner is None or addr!=self.owner[0]:
            end('no_controller');return []
        if now-self.owner_seen>=self.OWNER_TTL:
            self.owner=None;self.owner_seen=None;self.waiting.clear()
            end('controller_expired');return []
        expected=READS.get(data)
        kind='client_read'
        if expected is None and self.setting_allowed(addr,data,now):
            expected=0x27;kind='client_approved_settings'
        if expected is None:
            # Every calibration, sewing, upload, unknown and malformed command is denied.
            end('persistent_motion_or_unknown_blocked');return []
        self.owner_seen=now
        if len(self.waiting)==self.waiting.maxlen:
            end('queue_full');return []
        # Coalesce duplicate pending/queued exact request; never replay a write.
        if (self.pending and self.pending['client']==addr and self.pending['data']==data) or any(
                item[1]==addr and item[2]==data for item in self.waiting):
            end('duplicate_client_read');return []
        self.waiting.append((now,addr,data,expected,kind))
        end('queued_client_request')
        return self.tick(now)
    def on_back(self,addr,data,now):
        if addr!=self.peer:return []
        if self.pending is not None and now>=self.pending['deadline']:
            self._drop(now,self.pending['kind']+'_timeout')
        if not valid_frame(data):
            self.note(M,data,None,'invalid_back');return []
        p=self.pending
        if p is None or now>=p['deadline'] or data[3]!=p['expected']:
            self.note(M,data,None,'unmatched_machine_packet')
            # Only genuine unsolicited telemetry is offered to owner; not a response
            # to an unmatched/stale request, and not an ACK to a motion command.
            if self.online(now) and self.owner and self.owner_seen is not None and now-self.owner_seen<self.OWNER_TTL and data[3]==0x08 and len(data)==73:
                return [('front',self.owner[0],data)]
            return []
        kind=p['kind']
        if kind in ('discover','select'):
            if not self._validate_reply(p,data):
                self.note(M,data,None,'bad_machine_identity_or_handshake');return []
            self.pending=None
            self.note(M,data,None,'persistent_'+kind+'_verified')
            if kind=='discover':
                self.discover_reply=data
                return self._handshake(1,now)
            self.select_reply=data;self.phase='selected';self.verified=now
            self.last_heartbeat=None;self.fails=0;self.last_error=None
            self.probes.clear();self.next_probe=now
            return self.tick(now)
        # Exact response shapes for only the allowlisted opcodes.
        sizes={0x13:77,0x19:8,0x1f:5,0x2b:4,0x27:4}
        if len(data)!=sizes[data[3]]:
            self.note(M,data,None,'bad_machine_reply_size');return []
        self.pending=None
        self.note(M,data,None,'persistent_'+kind+'_verified')
        self.verified=now
        if data[3]==0x2b:self.last_heartbeat=now
        out=[]
        if p['client'] is not None and self.owner and p['client']==self.owner[0] and now-self.owner_seen<self.OWNER_TTL:
            out.append(('front',p['client'],data))
        return out+self.tick(now)
    def status(self, now):
        active=self.online(now)
        return {'ip':self.peer[0],'state':'selected' if active else self.phase,
                'lease_at':self.lease_at,'online':active,'upstream_selected':active,
                'last_response_age_seconds':None if self.verified is None else round(now-self.verified,3),
                'last_response_at':None if self.verified is None else time.time()-(now-self.verified),
                'last_keepalive_at':None if self.last_heartbeat is None else time.time()-(now-self.last_heartbeat),
                'controller_selected':active and self.owner is not None and now-self.owner_seen<self.OWNER_TTL,
                'last_error':self.last_error,'pending':self.pending['kind'] if self.pending else None,
                'allowed_client_count':len(self.clients),'mode':'read_only'}

class Runtime:
    mode='live'
    def __init__(self, session, journal, monitor):
        self.session=session;self.journal=journal;self.monitor=monitor
    def status(self):
        with self.session.lock:
            ds=self.session.status(time.monotonic())
            return {'mode':'live','live_relay':True,'machine_online':ds['online'],
                    'discovery':ds,'controller_selected':ds['controller_selected'],
                    'journal_events':self.journal.count(),'observation_errors':0,
                    'calibration_safety':{'last_decision':'read_only_always_blocked',
                    'explicit_removal_confirmation_required':True},
                    'connection_only':True,'discovery_only':False,
                    'monitor':self.monitor.snapshot()}
    def design(self):return self.monitor.design()

def persistent_identity(path):
    path=Path(path)
    try: identity=path.read_text().strip()
    except FileNotFoundError:
        identity='{'+str(uuid.uuid4())+'}'
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as f:f.write(identity+'\n')
    if not uuidfield(identity.encode().ljust(40,b'\0')):raise ValueError('bad identity file')
    return identity

def lease_watch(config, out, stop):
    # journal follows only the authorized/dedicated DHCP unit and its exact MAC/IP.
    since=time.time()-86400
    while not stop.is_set():
        # Include the most recent validated lease on startup.
        p=subprocess.Popen(['journalctl','--unit=aurora-dhcp.service','--since=@'+str(int(since)),
                            '--follow','--output=json','--no-pager','--grep=DHCPACK'],
                            stdout=subprocess.PIPE,text=True,encoding='utf-8',errors='replace')
        try:
            for line in p.stdout:
                if stop.is_set():break
                try:e=lease_event(json.loads(line),config['mac'],config['interface'],config['network'])
                except (ValueError,TypeError):continue
                if e and e['ip']==config['peer']:
                    since=max(since,e['lease_at'])
                    out.put(e)
        finally:
            p.terminate()
            try:p.wait(2)
            except subprocess.TimeoutExpired:p.kill();p.wait()
        if not stop.is_set():time.sleep(2)

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument('--config',required=True,type=Path)
    a.add_argument('--journal',required=True,type=Path)
    a.add_argument('--identity',required=True,type=Path)
    a.add_argument('--status',required=True,type=Path)
    a.add_argument('--http-port',type=int,default=8767)
    args=a.parse_args()
    cfg=json.loads(args.config.read_text())
    net=ipaddress.IPv4Network(cfg['network'])
    adv=ipaddress.IPv4Address(cfg['advertise'])
    bk=ipaddress.IPv4Address(cfg['bind_ip']); peer=ipaddress.IPv4Address(cfg['peer'])
    if net.prefixlen!=24 or bk not in net or peer not in net or bk==peer or adv in net:
        a.error('isolated upstream subnet required')
    if not cfg.get('clients') or any(ipaddress.IPv4Address(x) in net or not ipaddress.IPv4Address(x).is_private or x==str(adv) for x in cfg['clients']):
        a.error('explicit authorized client IPs outside upstream network required')
    stop=threading.Event(); events=queue.Queue(); journal=Journal(args.journal); monitor=Monitor()
    def note(direction,raw,forwarded,action):
        journal.record(time.time(),direction,raw,forwarded,action)
        # Monitor only actual upstream transactions/verified replies, not synthetic client replies.
        if action.startswith('persistent_') and (action.endswith('_sent') or action.endswith('_verified')):
            try:monitor.observe(direction,raw,time.time())
            except Exception:pass
    session=Session(str(bk),str(peer),cfg['mac'],str(adv),persistent_identity(args.identity),
                    cfg['clients'],cfg.get('allow_approved_settings') is True,note)
    runtime=Runtime(session,journal,monitor)
    front=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    back=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    front.bind(('0.0.0.0',8888));back.bind((str(bk),8889))
    front.setblocking(False);back.setblocking(False)
    http=serve_http('127.0.0.1',args.http_port,runtime)
    h=threading.Thread(target=http.serve_forever,daemon=True);h.start()
    t=threading.Thread(target=lease_watch,args=(cfg,events,stop),daemon=True);t.start()
    print('Aurora persistent read-only service started; waiting for authorized DHCPACK',flush=True)
    old_status=None;last_write=0
    def deliver(out):
        for ch,addr,data in out:
            (front if ch=='front' else back).sendto(data,addr)
    try:
        while True:
            readable,_,_=select.select([front,back],[],[],.15)
            with session.lock:
                # Coalesce historical events to latest without creating obsolete sessions.
                last=None
                while True:
                    try:
                        e=events.get_nowait()
                        if last is None or e['lease_at']>last['lease_at']:last=e
                    except queue.Empty:break
                if last:deliver(session.on_lease(last['ip'],time.monotonic(),time.time(),last['lease_at']))
                for sock in readable:
                    try:data,addr=sock.recvfrom(65535)
                    except BlockingIOError:continue
                    now=time.monotonic()
                    deliver(session.on_front(addr,data,now) if sock is front else session.on_back(addr,data,now))
                now=time.monotonic();deliver(session.tick(now))
                status=session.status(now)
                key=(status['state'],status['online'],status['controller_selected'],status['last_error'])
                if key!=old_status or now-last_write>=1:
                    write_state(args.status,status)
                    if key!=old_status:
                        print('Aurora state:',key,flush=True)
                    old_status=key;last_write=now
    finally:
        stop.set();http.shutdown();http.server_close();front.close();back.close();journal.close()
if __name__=='__main__':main()

