"""Authenticated loopback API for the persistent Aurora session, never a second UDP client."""
import base64,binascii,hashlib,hmac,json,os,sqlite3,struct,threading,time,uuid
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from gateway import frame,valid_frame
from monitor import decode_zhs,_delta,MAX_FILE
from persistent_transparent import TransparentSession,PHONE,C,M
import persistent_calibration as pc

def decode_settings(payload):
    if len(payload)!=2:raise ValueError('expected exactly two settings bytes')
    a,b=payload
    return dict(raw=payload.hex().upper(),trim_jump=bool(a&2),jump_trim_mm=(a&28)>>2,
        trim_color_change=bool(a&64),trim_end=bool(a&128),tie_first=bool(b&1),
        tie_last=bool(b&2),upper_thread_sensor=bool(b&4),lower_thread_sensor=bool(b&8),
        unknown_a=a&0x21,unknown_b=b&0xf0)

def jump_trim_settings(payload,mm):
    if not isinstance(payload,bytes) or len(payload)!=2 or type(mm) is not int or mm not in (3,4,5,6):
        raise ValueError('verified settings and tested trim length required')
    return bytes(((payload[0]&~0x1e)|0x02|(mm<<2),payload[1]))

def validate_design(data):
    if not isinstance(data,bytes):raise ValueError('bytes required')
    d=decode_zhs(data)
    if d['hoop_mm'] not in ([50,70],[120,180]):raise ValueError('unsupported hoop')
    if not d['header_bounds_match']:raise ValueError('header bounds disagree')
    # Check the full trajectory, not only needle penetrations; 0.1mm coordinates.
    start=struct.unpack_from('<I',data,15)[0]
    w,h=(round(v*5) for v in d['hoop_mm']);x=y=0
    for i in range(start,len(data),3):
        op,a,b=data[i:i+3]
        if op in (1,2):
            dx,dy=_delta(a,b,d['delta_convention']=='extended');x+=dx;y+=dy
            if abs(x)>w or abs(y)>h:raise ValueError('trajectory outside hoop')
    return {k:v for k,v in d.items() if k!='blocks'}

def u32(b,i):return struct.unpack_from('<I',b,i)[0]
def header(data,identity):
    name=identity.rstrip(b'\0')+b'_tmp.zhs'
    return frame(0x0e,struct.pack('<I',len(data))+name.ljust(64,b'\0')+struct.pack('<I',sum(data)))
def chunk(data,idx):
    end=min((idx+1)*256,len(data))
    return frame(0x10,struct.pack('<III',end,(len(data)+255)//256,idx)+data[idx*256:end].ljust(256,b'\0')+b'\1')

class ApiSession(TransparentSession):
    def __init__(self,*a,**kw):
        self.api_transfer=None;self.api_result=None;self.api_results={}
        self.api_calibrated=False
        super().__init__(*a,**kw)
    def begin_upload(self,data,confirmations,now,settings_payload=None):
        if any(confirmations.get(k) is not True for k in ('confirm_replace','confirm_area_clear','confirm_foot_raised','confirm_needle_up')):
            raise ValueError('Operator must confirm replacement, clear carriage, foot raised, needle up')
        d=validate_design(data)
        hoop_code={(50,70):2,(120,180):1}[tuple(d['hoop_mm'])]
        if settings_payload is not None and (not isinstance(settings_payload,bytes) or len(settings_payload)!=2):raise ValueError('invalid settings payload')
        if not self.online(now):raise ValueError('machine offline')
        if self.owner_is_phone(now) or self.pending or self.attempt or self.app_expected or self.front_queue or any(self.app_handshakes.values()) or self.api_transfer:
            raise ValueError('controller busy; close MyPatterns and wait for release')
        if not (self.api_calibrated or (len(self.select_reply)==179 and self.select_reply[176:178]==b'\1\0')):
            raise ValueError('calibration not verified; calibrate using MyPatterns')
        ident=uuid.uuid4().hex
        self.api_transfer=dict(id=ident,kind='upload',data=data,sha256=d['sha256'],stage='status',index=0,total=(len(data)+255)//256,deadline=now+3,expected=None,final05=False,final25=False,hoop_code=hoop_code,settings_payload=settings_payload)
        self.api_result=dict(id=ident,kind='upload',state='queued',stage='status',sha256=d['sha256'],blocks=0,total=self.api_transfer['total'])
        return dict(self.api_result)
    def begin_calibration(self,confirmations,now):
        if any(confirmations.get(k) is not True for k in ('confirm_hoop_removed','confirm_foot_raised','confirm_needle_up')):
            raise ValueError('Operator must confirm hoop removed, foot raised, needle up')
        if not self.online(now):raise ValueError('machine offline')
        if self.owner_is_phone(now) or self.pending or self.attempt or self.app_expected or self.front_queue or any(self.app_handshakes.values()) or self.api_transfer:
            raise ValueError('controller busy; close MyPatterns and wait for release')
        ident=uuid.uuid4().hex
        self.api_calibrated=False
        self.api_transfer=dict(id=ident,kind='calibration',stage='status',index=0,total=0,deadline=now+3,
                              confirmation_deadline=now+8,expected=None,status_at=None,hoop_at=None)
        self.api_result=dict(id=ident,kind='calibration',state='queued',stage='status',blocks=0,total=0)
        return dict(self.api_result)
    def _api_finish(self,state,reason=None):
        t=self.api_transfer
        if t is None:return
        self.api_result.update(state=state,stage=t['stage'],blocks=t['index'],error=reason)
        self.api_results[t['id']]=dict(self.api_result)
        while len(self.api_results)>32:self.api_results.pop(next(iter(self.api_results)))
        self.api_transfer=None
    def _drop(self,now,reason):
        if self.api_transfer:self._api_finish('failed',reason)
        self.api_calibrated=False
        super()._drop(now,reason)
    def _api_abort(self,now,reason):
        self._api_finish('failed',reason)
        self._drop(now,'api_'+reason)
        return []
    def _api_send(self,now):
        t=self.api_transfer
        if not t:return []
        stage=t['stage']
        if stage=='status':q,e,timeout=frame(0x1e,b'\4'),0x1f,4
        elif stage=='hoop':q,e,timeout=frame(0x18),0x19,4
        elif stage=='calibrate':
            if not (t['kind']=='calibration' and now<t['confirmation_deadline'] and
                    t['status_at'] is not None and t['hoop_at'] is not None and
                    0<=now-t['status_at']<=3 and 0<=now-t['hoop_at']<=3):
                return self._api_abort(now,'calibration_preflight_expired')
            q,e,timeout=frame(0x2c),0x2d,10
        elif stage=='settings':q,e,timeout=frame(0x26,t['settings_payload']),0x27,4
        elif stage=='prepare1':q,e,timeout=frame(0x24,b'\1'),0x25,6
        elif stage=='prepare2':q,e,timeout=frame(0x14),0x15,10
        elif stage=='header':q,e,timeout=header(t['data'],self.identity),0x0f,6
        elif stage=='blocks':q,e,timeout=chunk(t['data'],t['index']),0x11,4
        elif stage=='final':q,e,timeout=frame(0x24,b'\1'),0x25,12
        elif stage=='readback':q,e,timeout=frame(0x12),0x13,6
        else:return self._api_abort(now,'invalid_stage')
        t.update(expected=e,deadline=now+timeout)
        self.api_result.update(state='calibrating' if t['kind']=='calibration' else 'transferring',stage=stage,blocks=t['index'])
        self.log(C,q,q,'persistent_api_'+stage+'_sent')
        return [('back',self.peer,q)]
    def tick(self,now):
        t=self.api_transfer
        if t:
            if now>=self.lease_deadline:return self._api_abort(now,'lease_expired')
            if now>=t['deadline']:return self._api_abort(now,'reply_timeout')
            if t['expected'] is None:return self._api_send(now)
            return []
        return super().tick(now)
    def on_lease(self,ip,now,wall,lease_at):
        if self.api_transfer and ip==self.peer[0] and self.lease_at is not None and lease_at>self.lease_at:
            self._api_abort(now,'lease_changed')
        return super().on_lease(ip,now,wall,lease_at)
    def on_front(self,addr,data,now):
        if self.api_transfer:
            if addr in self.clients:self.log(C,data,None,'api_busy_front_blocked')
            return []
        if addr==PHONE and valid_frame(data) and data[3]==0x2c:self.api_calibrated=False
        return super().on_front(addr,data,now)
    def on_back(self,addr,data,now):
        t=self.api_transfer
        if not t:
            # Only the genuine guarded calibration completion can set the latch.
            before=bool(self.attempt and self.attempt.get('sent'))
            out=super().on_back(addr,data,now)
            if before and addr==self.peer and valid_frame(data) and len(data)==5 and data[3:]==b'\x2d\0' and self.decision=='machine_result_0':
                self.api_calibrated=True
            return out
        if addr!=self.peer:return []
        if now>=t['deadline']:return self._api_abort(now,'reply_timeout')
        if not valid_frame(data):return self._api_abort(now,'invalid_reply')
        op=data[3];stage=t['stage']
        if op in (0x1c,0x08):return self._api_abort(now,'machine_activity')
        if op==0x05 and stage=='final':
            if len(data)!=8 or u32(data,4)!=0:return self._api_abort(now,'finalization_refused')
            t['final05']=True
            self.log(M,data,None,'persistent_api_final_event_verified')
            self.verified=now
            if not t['final25']:return []
        elif op!=t['expected']:
            if t['kind']=='calibration':return self._api_abort(now,'calibration_ambiguous_reply')
            self.log(M,data,None,'api_unmatched_reply')
            return []
        else:
            sizes={0x1f:5,0x19:8,0x25:4,0x15:4,0x0f:4,0x11:8,0x13:77,0x2d:5,0x27:4}
            if len(data)!=sizes.get(op):return self._api_abort(now,'bad_reply_size')
            if op==0x11 and u32(data,4)!=t['index']:
                self.log(M,data,None,'api_stale_block_ack');return []
            self.log(M,data,None,'persistent_api_'+stage+'_verified')
            self.verified=now
            if stage=='final':
                t['final25']=True
                if not t['final05']:return []
        if stage=='status':
            if data[4]!=0:return self._api_abort(now,'machine_not_idle')
            if t['kind']=='calibration':t['status_at']=now
            t['stage']='hoop'
        elif stage=='hoop':
            if t['kind']=='calibration':
                if u32(data,4)!=0:return self._api_abort(now,'hoop_installed')
                t['hoop_at']=now
                t['stage']='calibrate'
            else:
                if u32(data,4)!=t['hoop_code']:return self._api_abort(now,'hoop_mismatch')
                t['stage']='settings' if t['settings_payload'] is not None else 'prepare1'
        elif stage=='calibrate':
            if data[4]!=0:return self._api_abort(now,'calibration_refused')
            self.api_calibrated=True;self._api_finish('complete');self.next_probe=now
            return []
        elif stage=='settings':
            self.api_result['settings_acknowledged']=t['settings_payload'].hex().upper()
            t['stage']='prepare1'
        elif stage=='prepare1':t['stage']='prepare2'
        elif stage=='prepare2':t['stage']='header'
        elif stage=='header':t['stage']='blocks'
        elif stage=='blocks':
            t['index']+=1
            if t['index']==t['total']:t['stage']='final'
        elif stage=='final':t['stage']='readback'
        elif stage=='readback':
            if u32(data,4)!=len(t['data']) or u32(data,72)!=sum(t['data']):
                return self._api_abort(now,'readback_mismatch')
            self._api_finish('complete');self.next_probe=now
            return []
        t['expected']=None
        return self._api_send(now)
    def status(self,now):
        st=super().status(now)
        st.update(api_busy=self.api_transfer is not None,api_upload=None if self.api_result is None else dict(self.api_result))
        return st

class ApiState:
    def __init__(self,runtime,observer,controller):
        if len(observer)<32 or len(controller)<32 or observer==controller:raise ValueError('distinct strong tokens required')
        self.runtime=runtime; self.observer=observer;self.controller=controller
        self.lock=threading.RLock();self.designs={};self.intents={}
    def role(self,header):
        if not isinstance(header,str) or not header.startswith('Bearer '):return None
        token=header[7:]
        if not token.isascii():return None
        if hmac.compare_digest(token,self.controller):return 'controller'
        if hmac.compare_digest(token,self.observer):return 'observer'
        return None
    def stage(self,body):
        if set(body)!={'zhs_base64'} or not isinstance(body['zhs_base64'],str):raise ValueError('expected zhs_base64')
        try:data=base64.b64decode(body['zhs_base64'],validate=True)
        except (ValueError,binascii.Error):raise ValueError('invalid base64')
        d=validate_design(data)
        with self.lock:
            if len(self.designs)>=16 and d['sha256'] not in self.designs:self.designs.pop(next(iter(self.designs)))
            self.designs[d['sha256']]=data
        return d
    def submit(self,body):
        allowed={'design_id','intent_id','confirm_replace','confirm_area_clear','confirm_foot_raised','confirm_needle_up'}
        if set(body) not in (allowed,allowed|{'jump_trim_mm'}):raise ValueError('expected design_id, intent_id and four physical confirmations')
        try:intent=uuid.UUID(body['intent_id']).hex
        except (ValueError,TypeError,AttributeError):raise ValueError('intent_id must be UUID')
        key=body['design_id']
        if not isinstance(key,str):raise ValueError('invalid design_id')
        trim=body.get('jump_trim_mm')
        if 'jump_trim_mm' in body and (type(trim) is not int or trim not in (3,4,5,6)):raise ValueError('unsupported trim length')
        intent_key=(key,trim)
        with self.lock,self.runtime.session.lock:
            if intent in self.intents:
                old_key,job=self.intents[intent]
                if intent_key!=old_key:raise ValueError('intent already used for another design or trim setting')
                return self.job(job)
            if len(self.intents)>=256:raise ValueError('intent cache full; administrator maintenance required')
            if key not in self.designs:raise ValueError('design not prepared')
            payload=None
            if trim is not None:
                last=self.settings().get('settings')
                if last is None:raise ValueError('no verified settings request/ACK')
                payload=jump_trim_settings(bytes.fromhex(last['raw']),trim)
            result=self.runtime.session.begin_upload(self.designs[key],body,time.monotonic(),settings_payload=payload)
            self.intents[intent]=(intent_key,result['id'])
            return result
    def calibrate(self,body):
        allowed={'intent_id','confirm_hoop_removed','confirm_foot_raised','confirm_needle_up'}
        if set(body)!=allowed:raise ValueError('expected intent_id and three physical confirmations')
        try:intent=uuid.UUID(body['intent_id']).hex
        except (ValueError,TypeError,AttributeError):raise ValueError('intent_id must be UUID')
        with self.lock,self.runtime.session.lock:
            if intent in self.intents:
                key,job=self.intents[intent]
                if key!='calibration':raise ValueError('intent already used')
                return self.job(job)
            if len(self.intents)>=256:raise ValueError('intent cache full')
            result=self.runtime.session.begin_calibration(body,time.monotonic())
            self.intents[intent]=('calibration',result['id'])
            return result
    def job(self,ident):
        s=self.runtime.session
        with s.lock:
            if s.api_result and s.api_result['id']==ident:return dict(s.api_result)
            return s.api_results.get(ident)
    def settings(self):
        p=self.runtime.journal.path
        # Strictly use an actual consecutive verified request+ACK, not a synthetic response.
        with sqlite3.connect('file:'+str(p)+'?mode=ro',uri=True) as c:
            rows=c.execute("select id,ts,opcode,raw from events where opcode in (38,39) and action in ('persistent_transparent_client_sent','persistent_transparent_machine_verified','persistent_client_approved_settings_sent','persistent_client_approved_settings_verified','persistent_api_settings_sent','persistent_api_settings_verified') order by id desc limit 100").fetchall()
        for a,b in zip(rows,rows[1:]):
            if a[2]==39 and b[2]==38 and len(b[3])==6 and a[1]-b[1] <= 3:
                return dict(last_ack_at=a[1],request_id=b[0],settings=decode_settings(b[3][4:6]),freshness='last_acknowledged_not_readback')
        return dict(settings=None)
def serve_api(state,port=8768):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*a):pass
        def answer(self,code,obj):
            data=json.dumps(obj,ensure_ascii=False,separators=(',',':')).encode()
            self.send_response(code);self.send_header('Content-Type','application/json');self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
        def check(self):
            if self.headers.get('Host','') not in (f'127.0.0.1:{self.server.server_port}',f'localhost:{self.server.server_port}') or self.headers.get('Origin'):
                self.answer(403,{'error':'invalid host/origin'});return None
            role=state.role(self.headers.get('Authorization',''))
            if not role:self.answer(401,{'error':'authorization required'})
            return role
        def do_GET(self):
            role=self.check()
            if not role:return
            path=urlsplit(self.path).path
            try:
                if path=='/v1/status':return self.answer(200,state.runtime.status())
                if path=='/v1/design':return self.answer(200,state.runtime.design())
                if path=='/v1/settings':return self.answer(200,state.settings())
                if path.startswith(('/v1/uploads/','/v1/calibrations/')):
                    r=state.job(path.rsplit('/',1)[1]);return self.answer(200 if r else 404,r or {'error':'not found'})
                self.answer(404,{'error':'not found'})
            except Exception:self.answer(503,{'error':'unavailable'})
        def do_POST(self):
            self.connection.settimeout(8)
            try:
                n=int(self.headers.get('Content-Length','-1'))
                if n<1 or n>1_400_000:raise ValueError('invalid content length')
                raw=self.rfile.read(n)
                if len(raw)!=n:raise ValueError('incomplete body')
            except (ValueError,OSError):return self.answer(400,{'error':'invalid body'})
            role=self.check()
            if not role:return
            if role!='controller':return self.answer(403,{'error':'observer read only'})
            path=urlsplit(self.path).path
            if path not in ('/v1/designs','/v1/uploads','/v1/calibrations'):return self.answer(404,{'error':'not found'})
            try:
                body=json.loads(raw)
                if not isinstance(body,dict):raise ValueError('object required')
                if path=='/v1/designs':return self.answer(201,state.stage(body))
                if path=='/v1/calibrations':return self.answer(202,state.calibrate(body))
                return self.answer(202,state.submit(body))
            except (ValueError,TypeError,KeyError) as e:self.answer(409 if path in ('/v1/uploads','/v1/calibrations') else 400,{'error':str(e)})
            except Exception:self.answer(503,{'error':'unavailable'})
        def do_PUT(self):self.answer(405,{'error':'unsupported'})
        do_DELETE=do_PUT;do_PATCH=do_PUT
    return ThreadingHTTPServer(('127.0.0.1',port),Handler)

def main():
    config=Path('/var/lib/aurora-gateway/api-tokens.json')
    tokens=json.loads(config.read_text())
    old_serve=pc.serve_http
    def combined(host,port,runtime):
        api=serve_api(ApiState(runtime,tokens['observer'],tokens['controller']))
        threading.Thread(target=api.serve_forever,daemon=True).start()
        return old_serve(host,port,runtime)
    pc.CalibrationSession=ApiSession
    pc.serve_http=combined
    pc.main()
if __name__=='__main__':main()

