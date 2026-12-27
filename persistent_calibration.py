"""S25-only, physically armed calibration extension of persistent Aurora gateway."""
import argparse, ipaddress, json, math, os, queue, select, socket, stat, threading, time, uuid
from pathlib import Path
from persistent import Session, Runtime, READS, SETTINGS, lease_watch, persistent_identity
from gateway import frame, valid_frame, serve_http, Journal
from discovery import write_state
from monitor import Monitor

C='client_to_machine'; M='machine_to_client'
S25='192.0.2.207'; CAL=frame(0x2c)
KNOWN_C={0,0x0e,0x10,0x12,0x14,0x18,0x1d,0x1e,0x24,0x26,0x2a,0x2c}
KNOWN_M={1,5,8,0x0f,0x11,0x13,0x15,0x19,0x1c,0x1f,0x25,0x27,0x2b,0x2d}

class CalibrationSession(Session):
    OWNER_TTL=180.0
    ARM_TTL=30.0
    PREFLIGHT_TTL=8.0
    READ_MAX_AGE=3.0
    RESULT_TIMEOUT=10.0
    def __init__(self,*args,calibration_client=None,arm_path=None,wall_clock=time.time,settings_experiment=False,**kwargs):
        super().__init__(*args,**kwargs)
        self.cal_client=(calibration_client,8889) if calibration_client else None
        if self.cal_client and (calibration_client!=S25 or self.cal_client not in self.clients):
            raise ValueError('only approved S25 may calibrate')
        self.arm_path=Path(arm_path) if arm_path else None
        self.wall_clock=wall_clock
        self.safety_session=None;self.attempt=None;self.decision='not_armed'
        self.settings_experiment=settings_experiment;self.idle_verified_at=None
        self.revoke()
    def revoke(self):
        if self.arm_path:
            try:self.arm_path.unlink(missing_ok=True)
            except OSError:pass # rotating session nonce prevents reuse even on filesystem failure
    def rotate(self):
        self.revoke()
        self.safety_session=uuid.uuid4().hex if self.owner else None
    def eligible(self,now):
        return bool(self.cal_client and self.arm_path and self.owner and self.owner[0]==self.cal_client
                    and self.online(now) and self.owner_seen is not None
                    and now-self.owner_seen<self.OWNER_TTL and self.safety_session and self.attempt is None)
    def context(self,now):
        return {'session':self.safety_session,'eligible':self.eligible(now),'checked_at':self.wall_clock()}
    def log(self,direction,data,forwarded,action):
        if self.attempt:action+='@attempt:'+self.attempt['id']
        self.note(direction,data,forwarded,action)
    def finish(self,decision):
        self.decision=decision
        if self.attempt:self.log(C,self.attempt['data'],None,'calibration_attempt_'+decision)
        self.attempt=None;self.rotate()
    def _drop(self,now,reason):
        self.idle_verified_at=None
        if self.attempt:self.finish(reason)
        super()._drop(now,reason)
        self.rotate()
    def on_lease(self,ip,now,wall,lease_at):
        newer=ip==self.peer[0] and lease_at<=wall+5 and wall-lease_at<=self.LEASE_TTL and (self.lease_at is None or lease_at>self.lease_at)
        if newer and self.lease_at is not None:
            if self.attempt and not self.attempt['sent']:
                self._drop(now,'calibration_lease_changed')
            self.rotate()
        return super().on_lease(ip,now,wall,lease_at)
    def claim(self,now):
        if not self.eligible(now):return None
        path=self.arm_path;claim=path.with_name('.claimed-arm-'+uuid.uuid4().hex)
        try:path.rename(claim)
        except OSError:return None
        try:
            fd=os.open(claim,os.O_RDONLY|os.O_NOFOLLOW)
            with os.fdopen(fd,'r',encoding='utf-8') as f:
                st=os.fstat(f.fileno())
                if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077 or st.st_size>4096):return None
                arm=json.load(f)
            issued=arm.get('issued_at')
            if (arm.get('session')!=self.safety_session or
                  any(arm.get(x) is not True for x in ('confirmed_removed','confirmed_foot_raised','confirmed_needle_up')) or
                  not isinstance(issued,(int,float)) or not math.isfinite(issued)):return None
            age=self.wall_clock()-issued
            if not 0<=age<self.ARM_TTL:return None
            return now+min(self.PREFLIGHT_TTL,self.ARM_TTL-age)
        except (OSError,ValueError,TypeError,AttributeError):return None
        finally:
            try:claim.unlink(missing_ok=True)
            except OSError:pass
    def current(self,now):
        a=self.attempt
        return bool(a and not a['sent'] and self.online(now) and self.owner==a['owner']
                    and self.safety_session==a['session'] and self.owner_seen is not None
                    and now-self.owner_seen<self.OWNER_TTL and now<=a['deadline'])
    def _send_cal(self,data,expected,kind,now,client=None,timeout=None):
        assert self.pending is None
        self.pending={'data':data,'expected':expected,'kind':kind,'sent':now,
                      'deadline':now+(self.TIMEOUT if timeout is None else timeout),'client':client}
        self.log(C,data,data,'persistent_'+kind+'_sent')
        return [('back',self.peer,data)]
    def step(self,now):
        a=self.attempt
        if not self.current(now):
            self.finish('preflight_expired');return []
        if a['stage']=='status':
            return self._send_cal(frame(0x1e,b'\x04'),0x1f,'calibration_status',now)
        if a['stage']=='hoop':
            return self._send_cal(frame(0x18),0x19,'calibration_hoop',now)
        if a['stage']=='send':
            for key in ('status','hoop'):
                value,sent,seen=a['readings'].get(key,(None,-1.,-1.))
                if value!=0 or not a['requested']<=sent<=seen<=now or now-seen>self.READ_MAX_AGE:
                    self.finish('unsafe_'+key);return []
            a['sent']=True
            self.idle_verified_at=None
            self.decision='forwarded'
            # The exact S25 app frame; arming, DHCP and reconnect never emit this.
            return self._send_cal(a['data'],0x2d,'calibration_result',now,a['owner'][0],self.RESULT_TIMEOUT)
        self.finish('invalid_stage');return []
    def tick(self,now):
        if self.attempt:
            if self.lease_at is None or now>=self.lease_deadline:
                self._drop(now,'lease_expired');return []
            if self.pending is not None and now>=self.pending['deadline']:
                self._drop(now,self.pending['kind']+'_timeout');return []
            if self.attempt['sent']:
                # Archived calibration: result +4.243 seconds, no mid-operation heartbeat.
                # Maintain exact pending result; never send a second motion command or
                # reselect a machine until result or timeout.
                return []
            if not self.current(now):
                self._drop(now,'preflight_expired');return []
            if self.pending is not None:return []
            return self.step(now)
        old=self.owner
        out=super().tick(now)
        if old is not None and self.owner!=old:self.rotate()
        return out
    def setting_allowed(self,addr,data,now):
        if not self.settings_experiment:
            return super().setting_allowed(addr,data,now)
        return bool(self.allowed_settings and addr==self.cal_client and self.attempt is None
                    and len(data)==6 and data[3]==0x26 and valid_frame(data)
                    and self.idle_verified_at is not None and 0<=now-self.idle_verified_at<=20)
    def on_front(self,addr,data,now):
        if addr not in self.clients:return []
        if self.pending is not None and now>=self.pending['deadline']:
            self._drop(now,self.pending['kind']+'_timeout')
        if valid_frame(data) and data[3]==0x2c:
            if data!=CAL:
                self.log(C,data,None,'calibration_bad_frame');return []
            if addr!=self.cal_client:
                self.log(C,data,None,'calibration_wrong_client');return []
            if self.attempt:
                self.log(C,data,None,'calibration_duplicate_blocked');return []
            deadline=self.claim(now)
            if deadline is None:
                self.decision='not_armed'
                self.log(C,data,None,'calibration_not_armed');return []
            self.attempt={'id':uuid.uuid4().hex[:12],'data':data,'owner':self.owner,
                          'session':self.safety_session,'requested':now,'deadline':deadline,
                          'stage':'status','readings':{},'sent':False}
            self.owner_seen=now;self.decision='preflight'
            self.log(C,data,None,'calibration_app_requested')
            return self.tick(now)
        if valid_frame(data) and data[3] not in KNOWN_C:
            self.log(C,data,None,'unknown_client_opcode')
            if self.attempt and not self.attempt['sent']:
                self._drop(now,'calibration_ambiguous_client_command')
            return []
        if self.settings_experiment and valid_frame(data) and data[3]==0x26 and not self.setting_allowed(addr,data,now):
            self.log(C,data,None,'settings_blocked_safety_or_wrong_client');return []
        if self.attempt and not self.attempt['sent'] and addr==self.cal_client and valid_frame(data) and data[3]!=0 and data not in READS and not(self.allowed_settings and data==SETTINGS):
            self.log(C,data,None,'persistent_motion_or_unknown_blocked')
            self._drop(now,'calibration_ambiguous_client_command');return []
        old=self.owner
        out=super().on_front(addr,data,now)
        if self.owner!=old:
            if self.attempt and not self.attempt['sent']:
                self._drop(now,'calibration_owner_changed');return []
            self.rotate()
        return out
    def on_back(self,addr,data,now):
        if addr!=self.peer:return []
        if self.pending is not None and now>=self.pending['deadline']:
            self._drop(now,self.pending['kind']+'_timeout')
        if not valid_frame(data):
            self.log(M,data,None,'invalid_back')
            if self.attempt and not self.attempt['sent']:
                self._drop(now,'calibration_invalid_machine_packet')
            return []
        if data[3] not in KNOWN_M:
            self.log(M,data,None,'unknown_machine_opcode')
            if self.attempt and not self.attempt['sent']:
                self._drop(now,'calibration_unknown_machine_packet')
            return []
        p=self.pending
        if p and data[3]==0x1f and len(data)==5 and p['expected']==0x1f and now<p['deadline']:
            self.idle_verified_at=now if data[4]==0 else None
        if p and p['kind'].startswith('calibration_'):
            if data[3]!=p['expected']:
                self.log(M,data,None,'unmatched_machine_packet')
                if not self.attempt['sent'] and data[3]!=0x08:
                    self._drop(now,'calibration_unmatched_machine_packet')
                return []
            size={0x1f:5,0x19:8,0x2d:5}[data[3]]
            if len(data)!=size:
                self.log(M,data,None,'bad_machine_reply_size')
                if not self.attempt['sent']:self._drop(now,'calibration_bad_machine_reply_size')
                return []
            self.pending=None
            self.log(M,data,None,'persistent_'+p['kind']+'_verified')
            self.verified=now
            if p['kind']=='calibration_result':
                out=[]
                if self.attempt and self.owner==self.attempt['owner'] and p['client']==self.owner[0] and now-self.owner_seen<self.OWNER_TTL:
                    out.append(('front',p['client'],data))
                self.finish('machine_result_'+str(data[4]))
                self.next_probe=now
                return out+self.tick(now)
            if not self.current(now):
                self.finish('preflight_expired');return self.tick(now)
            key='status' if p['kind']=='calibration_status' else 'hoop'
            value=data[4] if key=='status' else int.from_bytes(data[4:8],'little')
            if p['sent']<self.attempt['requested'] or value!=0:
                self.finish('unsafe_'+key);return self.tick(now)
            self.attempt['readings'][key]=(value,p['sent'],now)
            self.attempt['stage']='hoop' if key=='status' else 'send'
            return self.tick(now)
        # A stale duplicate/unknown response while preflight waits for an unrelated
        # outstanding request is ambiguous. Fail closed instead of reusing it.
        if self.attempt and not self.attempt['sent'] and (not p or data[3]!=p['expected']) and data[3]!=0x08:
            self.log(M,data,None,'unmatched_machine_packet')
            self._drop(now,'calibration_unmatched_machine_packet')
            return []
        return super().on_back(addr,data,now)
    def status(self,now):
        st=super().status(now)
        st.update(mode='armed_calibration_only' if self.cal_client else 'read_only',
                  calibration_permitted=bool(self.cal_client),calibration_owner_eligible=self.eligible(now),
                  calibration_inflight=bool(self.attempt),last_calibration_decision=self.decision)
        return st

class CalibrationRuntime(Runtime):
    def status(self):
        with self.session.lock:
            st=super().status();d=st['discovery']
            st['calibration_safety']={'last_decision':d['last_calibration_decision'],
                 'permission_enabled':d['calibration_permitted'],'owner_eligible':d['calibration_owner_eligible'],
                 'inflight':d['calibration_inflight'],'explicit_removal_confirmation_required':True,
                 'explicit_raised_foot_confirmation_required':True,'explicit_needle_up_confirmation_required':True,
                 'arm_ttl_seconds':self.session.ARM_TTL}
            return st

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument('--config',required=True,type=Path);a.add_argument('--journal',required=True,type=Path)
    a.add_argument('--identity',required=True,type=Path);a.add_argument('--status',required=True,type=Path)
    a.add_argument('--http-port',type=int,default=8766)
    a.add_argument('--arm-path',required=True,type=Path);a.add_argument('--arm-context',required=True,type=Path)
    args=a.parse_args();cfg=json.loads(args.config.read_text())
    net=ipaddress.IPv4Network(cfg['network']);adv=ipaddress.IPv4Address(cfg['advertise'])
    bk=ipaddress.IPv4Address(cfg['bind_ip']);peer=ipaddress.IPv4Address(cfg['peer'])
    if net.prefixlen!=24 or bk not in net or peer not in net or bk==peer or adv in net:a.error('isolated subnet required')
    if not cfg.get('clients') or any(ipaddress.IPv4Address(x) in net or not ipaddress.IPv4Address(x).is_private or x==str(adv) for x in cfg['clients']):a.error('authorized clients required')
    cal_client=cfg.get('calibration_client')
    if cal_client and (cal_client!=S25 or cal_client not in cfg['clients']):a.error('only approved S25 may calibrate')
    stop=threading.Event();events=queue.Queue();journal=Journal(args.journal);monitor=Monitor()
    def note(direction,raw,forwarded,action):
        journal.record(time.time(),direction,raw,forwarded,action)
        base=action.partition('@')[0]
        if base.startswith('persistent_') and (base.endswith('_sent') or base.endswith('_verified')):
            try:monitor.observe(direction,raw,time.time())
            except Exception:pass
    session=CalibrationSession(str(bk),str(peer),cfg['mac'],str(adv),persistent_identity(args.identity),
                   cfg['clients'],cfg.get('allow_approved_settings') is True,note,
                   calibration_client=cal_client,arm_path=args.arm_path,settings_experiment=cfg.get("allow_settings_experiment") is True)
    write_state(args.arm_context,session.context(time.monotonic()))
    runtime=CalibrationRuntime(session,journal,monitor)
    front=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);back=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    front.bind(('0.0.0.0',8888));back.bind((str(bk),8889));front.setblocking(False);back.setblocking(False)
    http=serve_http('127.0.0.1',args.http_port,runtime)
    threading.Thread(target=http.serve_forever,daemon=True).start()
    threading.Thread(target=lease_watch,args=(cfg,events,stop),daemon=True).start()
    print('Aurora persistent service; S25 armed calibration only; all other motion blocked',flush=True)
    old_status=None;last_write=0
    def deliver(out):
        for ch,addr,data in out:(front if ch=='front' else back).sendto(data,addr)
    try:
        while True:
            readable,_,_=select.select([front,back],[],[],.15)
            with session.lock:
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
                    now=time.monotonic();deliver(session.on_front(addr,data,now) if sock is front else session.on_back(addr,data,now))
                now=time.monotonic();deliver(session.tick(now));status=session.status(now)
                key=(status['state'],status['online'],status['controller_selected'],status['last_error'],status['last_calibration_decision'],status['calibration_owner_eligible'])
                if key!=old_status or now-last_write>=1:
                    write_state(args.status,status);write_state(args.arm_context,session.context(now))
                    if key!=old_status:print('Aurora state:',key,flush=True)
                    old_status=key;last_write=now
    finally:
        session.revoke()
        write_state(args.arm_context,{'session':None,'eligible':False,'checked_at':time.time()})
        stop.set();http.shutdown();http.server_close();front.close();back.close();journal.close()
if __name__=='__main__':main()

