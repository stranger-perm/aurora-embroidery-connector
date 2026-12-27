"""Transparent S25 MyPatterns proxy, preserving the physical calibration interlock."""
import collections,time
import persistent_calibration as pc
from persistent_calibration import CalibrationSession,CalibrationRuntime,CAL,S25,KNOWN_C,KNOWN_M
from gateway import frame,valid_frame,ipfield,parseip,rewrite,uuidfield
from persistent import READS,SETTINGS

C='client_to_machine';M='machine_to_client'
PHONE=(S25,8889)
EXPECTED={0x0e:0x0f,0x10:0x11,0x12:0x13,0x14:0x15,0x18:0x19,
          0x1e:0x1f,0x24:0x25,0x26:0x27,0x2a:0x2b}
SHAPES={0x13:77,0x19:8,0x1f:5,0x2b:4,0x27:4}
class TransparentSession(CalibrationSession):
    FRESH=9.0
    APP_IDLE=5.5
    APP_EXPECT_TTL=3.0
    HANDSHAKE_TTL=3.0
    QUEUE_LIMIT=256
    QUEUE_TTL=2.0
    def __init__(self,*args,**kwargs):
        self.front_queue=collections.deque()
        self.app_expected=collections.deque()
        self.app_handshakes={0:collections.deque(),1:collections.deque()}
        self.app_last=None
        super().__init__(*args,**kwargs)
        if PHONE not in self.clients:raise ValueError('trusted S25 endpoint required')
    def owner_is_phone(self,now):
        return bool(self.owner and self.owner[0]==PHONE and self.owner_seen is not None
                    and now-self.owner_seen<self.OWNER_TTL)
    def _drop(self,now,reason):
        for _,addr,data in self.front_queue:
            self.log(C,data,None,'transparent_queue_discarded_on_loss')
        self.front_queue.clear();self.app_expected.clear()
        for q in self.app_handshakes.values():q.clear()
        self.app_last=None
        super()._drop(now,reason)
    def _prune(self,now):
        expired=False
        while self.app_expected and now-self.app_expected[0][0]>=self.APP_EXPECT_TTL:
            self.app_expected.popleft();expired=True
        for q in self.app_handshakes.values():
            while q and now-q[0][0]>=self.HANDSHAKE_TTL:
                _,addr,data=q.popleft()
                self.log(C,data,None,'transparent_handshake_timeout')
                expired=True
        return expired
    def _queue(self,addr,data,now):
        if len(self.front_queue)>=self.QUEUE_LIMIT:
            self.log(C,data,None,'transparent_queue_full');return []
        self.front_queue.append((now,addr,data))
        self.log(C,data,None,'transparent_queued_internal_pending')
        if self.owner_is_phone(now):self.owner_seen=now
        return []
    def _relay_app(self,addr,data,now):
        self.owner_seen=now;self.app_last=now
        op=data[3]
        if op in EXPECTED:
            # These are advisory associations to keep gateway probes out of app traffic.
            # Unrecognized, duplicate, or different-shaped replies are never swallowed.
            if len(self.app_expected)>=self.QUEUE_LIMIT:self.app_expected.popleft()
            self.app_expected.append((now,EXPECTED[op]))
        action='persistent_transparent_client_sent' if op in KNOWN_C else 'persistent_transparent_unknown_client_sent'
        self.log(C,data,data,action)
        return [('back',self.peer,data)]
    def _relay_machine(self,data,now,action=None):
        self.verified=now
        if data[3]==0x2b and len(data)==4:self.last_heartbeat=now
        if data[3]==0x1f and len(data)==5:self.idle_verified_at=now if data[4]==0 else None
        for i,(_,op) in enumerate(self.app_expected):
            if op==data[3]:
                del self.app_expected[i];break
        if self.owner_is_phone(now):
            self.log(M,data,data,action or ('persistent_transparent_machine_verified' if data[3] in KNOWN_M else 'persistent_transparent_unknown_machine_verified'))
            return [('front',PHONE,data)]
        self.log(M,data,None,'transparent_machine_no_controller')
        return []
    def _send_phone_handshake(self,addr,data,now):
        flag=data[4]
        q=self.app_handshakes[flag]
        if len(q)>=16:
            self.log(C,data,None,'transparent_handshake_queue_full');return []
        forwarded=rewrite(data,[(5,21,ipfield(self.back_ip)),(21,61,self.identity)])
        q.append((now,addr,data));self.app_last=now
        if self.owner_is_phone(now):self.owner_seen=now
        self.log(C,data,forwarded,'persistent_transparent_handshake_sent')
        return [('back',self.peer,forwarded)]
    def _machine_handshake(self,data,now):
        if len(data)!=179:return None
        flag=0 if data[4]==1 else 1 if data[4] in (0,2) else None
        if flag is None:return None
        q=self.app_handshakes[flag]
        if not q:return None
        t,addr,raw=q[0]
        if now-t>=self.HANDSHAKE_TTL:return None
        fwd=rewrite(raw,[(5,21,ipfield(self.back_ip)),(21,61,self.identity)])
        if not self._validate_reply({'data':fwd,'kind':'discover' if flag==0 else 'select'},data):
            self.log(M,data,None,'transparent_bad_machine_handshake');return []
        q.popleft()
        if flag==0:self.discover_reply=data
        else:
            self.select_reply=data
            key=(addr,uuidfield(raw[21:61]))
            changed=self.owner!=key
            self.owner=key;self.owner_seen=now
            if changed:self.rotate()
        self.verified=now
        out=rewrite(data,[(5,61,raw[5:61]),(61,77,ipfield(self.advertise))])
        self.log(M,data,out,'persistent_transparent_handshake_verified')
        return [('front',addr,out)]
    def _cancel_preflight_for_app(self,now):
        # If an app command could affect physical state, cancel calibration before
        # transmitting it. Drain any already-sent probe, rather than misroute its reply.
        if self.attempt and not self.attempt['sent']:
            self.finish('preflight_cancelled_by_app_command')
            if self.pending and self.pending['kind'] in ('calibration_status','calibration_hoop'):
                self.pending['kind']='transparent_cancelled_probe'
    def on_front(self,addr,data,now):
        if addr not in self.clients:return []
        if not valid_frame(data):
            self.log(C,data,None,'invalid_front');return []
        self._prune(now)
        if self.pending is not None and now>=self.pending['deadline']:
            self._drop(now,self.pending['kind']+'_timeout')
        if addr!=PHONE:
            if data[3]==0 and len(data)==61 and data[4]==0:
                return super().on_front(addr,data,now)
            self.log(C,data,None,'observer_read_only');return []
        if data[3]==0x2c:
            # Always pass malformed/duplicate and actual calibration to existing
            # one-shot guard. It consumes physical arm before preflight.
            return super().on_front(addr,data,now)
        if not self.online(now) and not (self.attempt and self.attempt['sent'] and self.owner_is_phone(now)):
            self.log(C,data,None,'offline_no_reply');return []
        if data[3]==0:
            if len(data)!=61 or data[4] not in (0,1) or parseip(data[5:21])!=addr[0] or not uuidfield(data[21:61]):
                self.log(C,data,None,'bad_client_handshake');return []
            if self.attempt:
                return self._queue(addr,data,now)
            if self.pending is not None:return self._queue(addr,data,now)
            return self._send_phone_handshake(addr,data,now)
        if not self.owner_is_phone(now):
            self.log(C,data,None,'no_controller');return []
        if self.attempt and self.attempt['sent'] and data not in READS:
            self.log(C,data,None,'calibration_inflight_non_read_blocked');return []
        if self.attempt and not self.attempt['sent']:
            if data in READS:
                return self._queue(addr,data,now)
            # Other app commands are legitimate transparent requests. Cancel rather
            # than continue a now-ambiguous calibration attempt, then honor the app.
            self._cancel_preflight_for_app(now)
        if self.pending is not None and self.pending['kind']!='calibration_result':
            return self._queue(addr,data,now)
        return self._relay_app(addr,data,now)
    def on_back(self,addr,data,now):
        if addr!=self.peer:return []
        if self.pending is not None and now>=self.pending['deadline']:
            self._drop(now,self.pending['kind']+'_timeout')
        if not valid_frame(data):
            self.log(M,data,None,'invalid_back')
            if self.attempt and not self.attempt['sent']:self._drop(now,'calibration_invalid_machine_packet')
            return []
        if self.phase!='selected':
            # Real upstream discovery and selection are the only packets accepted
            # during reconnect, never relay stale replies from prior session.
            return super().on_back(addr,data,now)
        self._prune(now)
        if data[3]==1:
            if self.attempt and not self.attempt['sent']:
                self.log(M,data,None,'calibration_ambiguous_handshake')
                self._drop(now,'calibration_ambiguous_handshake');return []
            out=self._machine_handshake(data,now)
            if out is None:
                self.log(M,data,None,'unmatched_machine_handshake');return []
            return out+self.tick(now)
        p=self.pending
        if p and p['kind']=='calibration_result':
            if data[3]==0x2d:
                if len(data)!=5:
                    self.log(M,data,None,'invalid_calibration_result_size');return []
                # Keep the actual physical operation/result correlation, never synthesize.
                # Write raw/forwarded in one durable row additionally to guard decision.
                self.log(M,data,data,'transparent_calibration_result_forwarded')
                return super().on_back(addr,data,now)
            return self._relay_machine(data,now)
        if p and p['kind'] in ('calibration_status','calibration_hoop'):
            if data[3]==p['expected'] and len(data)==SHAPES[data[3]]:
                return super().on_back(addr,data,now)
            # No unrelated packet may authorize physical calibration. Forward it to
            # its real controller, cancel the guard and clear unsafe evidence.
            out=self._relay_machine(data,now)
            self._drop(now,'calibration_unmatched_machine_packet')
            return out
        if p and data[3]==p['expected'] and len(data)==SHAPES.get(data[3],-1):
            if p['kind']=='transparent_cancelled_probe':
                self.pending=None;self.verified=now
                self.log(M,data,None,'cancelled_preflight_probe_reply')
                return self.tick(now)
            return super().on_back(addr,data,now)
        # Anything else from the selected genuine machine is transparent, regardless
        # of opcode or advisory expectation. During guard wait, an unknown/ambiguous
        # packet can be delivered but never authorizes calibration.
        out=self._relay_machine(data,now)
        if self.attempt and not self.attempt['sent'] and data[3] not in KNOWN_M:
            self._drop(now,'calibration_unknown_machine_packet');return out
        return out+self.tick(now)
    def tick(self,now):
        expired=self._prune(now)
        if self.attempt:
            if expired and not self.attempt['sent']:
                self._drop(now,'calibration_prior_app_response_timeout');return []
            if self.attempt['sent']:
                return super().tick(now)
            if self.app_expected or any(self.app_handshakes.values()):
                if not self.current(now):self._drop(now,'preflight_expired')
                return []
            return super().tick(now)
        if self.lease_at is None or now>=self.lease_deadline:
            return super().tick(now)
        if self.pending is not None:
            if now>=self.pending['deadline']:self._drop(now,self.pending['kind']+'_timeout')
            return []
        if self.phase!='selected' or not self.online(now):return super().tick(now)
        if self.owner and not self.owner_is_phone(now):
            self.owner=None;self.owner_seen=None;self.rotate()
            self.app_expected.clear()
        # Flush only packets briefly held for a known internal read. No resending
        # anything actually forwarded; session failure discards unsent backlog.
        out=[]
        while self.front_queue and self.pending is None and not self.attempt:
            received,addr,data=self.front_queue.popleft()
            if now-received>self.QUEUE_TTL:
                self.log(C,data,None,'transparent_queue_expired');continue
            out.extend(self.on_front(addr,data,now))
        if self.pending is not None or self.attempt:return out
        if self.owner_is_phone(now):
            age=now-self.verified
            if age>=self.APP_IDLE and not self.app_expected and not any(self.app_handshakes.values()):
                # App has stopped producing actual responses. Probe only then;
                # no parallel heartbeat or periodic state reads during healthy traffic.
                if self.app_last is None or now-self.app_last>=self.APP_IDLE or age>=7:
                    out.extend(self._send(frame(0x2a),0x2b,'heartbeat',now))
            return out
        if any(self.app_handshakes.values()):
            return out
        return out+super().tick(now)
    def status(self,now):
        st=super().status(now)
        st.update(mode='transparent_S25_guarded_calibration',transparent=True,
                  controller_is_s25=self.owner_is_phone(now),queued_client_packets=len(self.front_queue),
                  outstanding_app_requests=len(self.app_expected),
                  last_app_age_seconds=None if self.app_last is None else round(now-self.app_last,3))
        return st

def main():
    # Reuse deployed configuration, journal, HTTP viewer, and physical arm context.
    pc.CalibrationSession=TransparentSession
    pc.main()
if __name__=='__main__':main()

