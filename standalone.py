"""Run the Aurora protocol locally, with no gateway, phone or cloud."""
import argparse, ipaddress, json, os, re, secrets, select, socket, threading, time
from pathlib import Path
from api_gateway import ApiSession, ApiState, serve_api
from persistent import persistent_identity, Runtime
from persistent_transparent import PHONE
from gateway import Journal, valid_frame
from monitor import Monitor

# No front-side UDP listener is created in standalone mode.
class LocalSession(ApiSession):
    def __init__(self, *a, enable_motion=False, **kw):
        super().__init__(*a, **kw)
        self.enable_motion = enable_motion
        self.last_activity = None
    def on_front(self, addr, data, now):
        return []
    def on_back(self, addr, data, now):
        if addr == self.peer and valid_frame(data) and data[3] in (8, 11, 28):
            # 0x0b is manual positioning; don't authorize motion over active telemetry.
            if data[3] != 11 or len(data) == 72:
                self.last_activity = now
        return super().on_back(addr, data, now)
    def check_motion(self, now):
        if not self.enable_motion:
            raise ValueError('motion disabled; restart with --enable-motion only under direct supervision')
        if self.last_activity is not None and now-self.last_activity < 10:
            raise ValueError('recent machine motion or interruption; verify machine physically stopped')
    def begin_upload(self, data, confirmations, now, settings_payload=None):
        self.check_motion(now)
        return super().begin_upload(data, confirmations, now, settings_payload)
    def begin_calibration(self, confirmations, now):
        self.check_motion(now)
        return super().begin_calibration(confirmations, now)

def private_address(value):
    addr=ipaddress.IPv4Address(value)
    if not any(addr in ipaddress.IPv4Network(net) for net in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):
        raise argparse.ArgumentTypeError('RFC1918 IPv4 address required')
    return str(addr)

def tokens(path):
    if not path.exists():
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'w') as f:
            json.dump({k:secrets.token_urlsafe(48) for k in ('observer','controller')},f)
    return json.loads(path.read_text())

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--machine-ip',required=True,type=private_address)
    p.add_argument('--machine-mac',required=True)
    p.add_argument('--state-dir',type=Path,default=Path.home()/'.aurora-connector')
    p.add_argument('--port',type=int,default=8768)
    p.add_argument('--enable-motion',action='store_true',help='allow explicitly confirmed upload/calibration; never starts sewing')
    a=p.parse_args()
    if not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}',a.machine_mac):
        p.error('MAC must be six colon-separated hex octets')
    a.state_dir.mkdir(parents=True,exist_ok=True)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as route:
        route.connect((a.machine_ip,8888)); local=route.getsockname()[0]
    if local==a.machine_ip: p.error('machine must be a separate host')
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as back:
        back.bind((local,8889)); back.setblocking(False)
        journal=Journal(a.state_dir/'events.sqlite3'); monitor=Monitor()
        def note(direction,raw,forwarded,action):
            journal.record(time.time(),direction,raw,forwarded,action)
            if (direction=='machine_to_client' and valid_frame(raw) and action not in ('invalid_back','bad_machine_identity_or_handshake','bad_machine_reply_size','unmatched_machine_handshake')) or (direction=='client_to_machine' and action.endswith('_sent')):
                try: monitor.observe(direction,raw,time.time())
                except (ValueError,IndexError,TypeError): pass
        session=LocalSession(local,a.machine_ip,a.machine_mac,local,persistent_identity(a.state_dir/'identity.txt'),[PHONE[0]],False,note,enable_motion=a.enable_motion)
        runtime=Runtime(session,journal,monitor)
        t=tokens(a.state_dir/'api-tokens.json')
        http=serve_api(ApiState(runtime,t['observer'],t['controller']),a.port)
        worker=threading.Thread(target=http.serve_forever,daemon=True); worker.start()
        print(f'Aurora local API: http://127.0.0.1:{http.server_port}; credentials in state directory. Motion: {a.enable_motion}',flush=True)
        def deliver(out):
            for channel,addr,data in out:
                if channel=='back': back.sendto(data,addr)
        try:
            # Explicit operator configuration supplies the endpoint, not a DHCP event.
            # Each handshake still verifies the genuine machine IP and MAC.
            now=time.monotonic(); wall=time.time()
            deliver(session.on_lease(a.machine_ip,now,wall,wall))
            while True:
                readable,_,_=select.select([back],[],[],.15)
                with session.lock:
                    now=time.monotonic()
                    if readable:
                        data,addr=back.recvfrom(65535);deliver(session.on_back(addr,data,now))
                    if not session.api_transfer and session.lease_deadline-now<60:
                        # Local configuration remains valid until the operator stops the process.
                        wall=time.time(); deliver(session.on_lease(a.machine_ip,now,wall,wall))
                    deliver(session.tick(now))
        except KeyboardInterrupt: pass
        finally:
            http.shutdown(); http.server_close(); journal.close()
if __name__=='__main__':main()

