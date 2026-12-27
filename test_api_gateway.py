import pathlib,sys,unittest,hashlib,time,struct
from gateway import frame, valid_frame
from api_gateway import ApiSession, validate_design, decode_settings
ROOT=pathlib.Path(__file__).resolve().parent
from synthetic_fixture import make_zhs
DATA=make_zhs()
def session():
 s=ApiSession('198.51.100.1','198.51.100.250','00:00:00:00:00:00','192.0.2.100','{00000000-0000-4000-8000-000000000000}',['192.0.2.207','192.0.2.160'],False)
 s.lease_at=time.time();s.lease_deadline=1000;s.phase='selected';s.verified=100
 s.discover_reply=b'x';r=bytearray(179);r[176]=1;s.select_reply=bytes(r)
 s.last_heartbeat=100;s.next_probe=1000
 return s
CONF={'confirm_replace':True,'confirm_area_clear':True,'confirm_foot_raised':True,'confirm_needle_up':True}
class Tests(unittest.TestCase):
 def test_settings(self):
  z=decode_settings(bytes.fromhex('CF06'))
  self.assertEqual(z['jump_trim_mm'],3)
  self.assertTrue(z['trim_color_change']);self.assertFalse(z['tie_first'])
  self.assertTrue(z['upper_thread_sensor']);self.assertFalse(z['lower_thread_sensor'])
 def test_valid(self):
  d=validate_design(DATA)
  self.assertEqual(d['total_stitches'],300)
  self.assertEqual(d['hoop_mm'],[50,70])
  with self.assertRaises(ValueError): validate_design(b'HSING12')
 def test_busy(self):
  s=session();s.owner=(('192.0.2.207',8889),'phone');s.owner_seen=100
  with self.assertRaises(ValueError):s.begin_upload(DATA,CONF,100)
  self.assertIsNone(s.api_transfer)
 def test_no_confirmation(self):
  s=session()
  with self.assertRaises(ValueError):s.begin_upload(DATA,{'confirm_replace':True},100)
  self.assertIsNone(s.api_transfer)
 def test_wrong_hoop(self):
  s=session();s.begin_upload(DATA,CONF,100)
  self.assertEqual(s.tick(100)[0][2][3],0x1e)
  out=s.on_back(s.peer,frame(0x1f,b'\0'),100.1);self.assertEqual(out[0][2][3],0x18)
  out=s.on_back(s.peer,frame(0x19,struct.pack('<I',0)),100.2)
  self.assertFalse(out);self.assertEqual(s.api_result['state'],'failed')
 def test_timeout_no_resend(self):
  s=session();s.begin_upload(DATA,CONF,100);s.tick(100)
  self.assertFalse(s.tick(106))
  self.assertEqual(s.api_result['state'],'failed')
  self.assertIsNone(s.api_transfer)
 def test_upload(self):
  s=session();s.begin_upload(DATA,CONF,100)
  t=100
  out=s.tick(t);sent=[]
  while s.api_transfer:
   self.assertEqual(len(out),1);q=out[0][2];self.assertTrue(valid_frame(q));op=q[3];sent.append(op);t+=.01
   if op==0x1e:r=frame(0x1f,b'\0')
   elif op==0x18:r=frame(0x19,struct.pack('<I',2))
   elif op==0x14:r=frame(0x15)
   elif op==0x0e:r=frame(0x0f);self.assertEqual(struct.unpack_from('<I',q,4)[0],len(DATA))
   elif op==0x10:
    idx=struct.unpack_from('<I',q,12)[0];self.assertEqual(q[16:16+min(256,len(DATA)-idx*256)],DATA[idx*256:(idx+1)*256]);r=frame(0x11,struct.pack('<I',idx))
   elif op==0x24:
    if sent.count(0x24)>1:
     self.assertFalse(s.on_back(s.peer,frame(5,b'\0'*4),t))
    r=frame(0x25)
   elif op==0x12:
    payload=bytearray(73);struct.pack_into('<I',payload,0,len(DATA));struct.pack_into('<I',payload,68,sum(DATA));payload[72]=1;r=frame(0x13,payload)
   else:self.fail(hex(op))
   out=s.on_back(s.peer,r,t)
  self.assertEqual(s.api_result['state'],'complete')
  self.assertEqual(sent.count(0x10),(len(DATA)+255)//256)
  self.assertNotIn(0x2c,sent)
 def test_phone_not_preempting_api(self):
  s=session();s.begin_upload(DATA,CONF,100);s.tick(100)
  self.assertEqual(s.on_front(('192.0.2.207',8889),frame(0x2c),100.01),[])
  self.assertIsNotNone(s.api_transfer)
if __name__=='__main__':unittest.main()

class HTTPTests(unittest.TestCase):
 def test_authenticated_roles_and_stage(self):
  import threading,urllib.request,urllib.error,json,base64
  from api_gateway import ApiState,serve_api
  class R:
   def __init__(self):self.session=session()
   def status(self):return {'machine_online':True}
   def design(self):return None
  st=ApiState(R(),'o'*40,'c'*40)
  http=serve_api(st,0);th=threading.Thread(target=http.serve_forever,daemon=True);th.start()
  url='http://127.0.0.1:'+str(http.server_port)
  def call(path,token=None,body=None):
   headers={'Content-Type':'application/json'}
   if token:headers['Authorization']='Bearer '+token
   req=urllib.request.Request(url+path,data=None if body is None else json.dumps(body).encode(),headers=headers)
   try:
    with urllib.request.urlopen(req,timeout=2) as r:return r.status,json.load(r)
   except urllib.error.HTTPError as e:return e.code,json.load(e)
  try:
   self.assertEqual(call('/v1/status')[0],401)
   self.assertEqual(call('/v1/status','o'*40),(200,{'machine_online':True}))
   self.assertEqual(call('/v1/designs','o'*40,{'zhs_base64':'AA=='})[0],403)
   self.assertEqual(call('/v1/designs','c'*40,{'zhs_base64':'AA=='})[0],400)
   status,d=call('/v1/designs','c'*40,{'zhs_base64':base64.b64encode(DATA).decode()})
   self.assertEqual(status,201);self.assertEqual(d['total_stitches'],300)
   self.assertEqual(call('/v1/uploads','c'*40,{'design_id':d['sha256']})[0],409)
   self.assertEqual(call('/v1/calibrate','c'*40,{})[0],404)
   self.assertIsNone(st.runtime.session.api_transfer)
  finally:http.shutdown();http.server_close();th.join()

class CalibrationApiTests(unittest.TestCase):
 CONF=dict(confirm_hoop_removed=True,confirm_foot_raised=True,confirm_needle_up=True)
 def test_no_hoop_one_shot(self):
  s=session();s.begin_calibration(self.CONF,100)
  self.assertEqual(s.tick(100)[0][2],frame(0x1e,b'\4'))
  self.assertEqual(s.on_back(s.peer,frame(0x1f,b'\0'),100.1)[0][2],frame(0x18))
  self.assertEqual(s.on_back(s.peer,frame(0x19,struct.pack('<I',0)),100.2)[0][2],frame(0x2c))
  self.assertFalse(s.tick(100.3))
  self.assertFalse(s.on_back(s.peer,frame(0x2d,b'\0'),104))
  self.assertTrue(s.api_calibrated);self.assertEqual(s.api_result['state'],'complete')
 def test_hoop_blocks_calibration(self):
  s=session();s.begin_calibration(self.CONF,100);s.tick(100);s.on_back(s.peer,frame(0x1f,b'\0'),100.1)
  self.assertFalse(s.on_back(s.peer,frame(0x19,struct.pack('<I',2)),100.2))
  self.assertEqual(s.api_result['state'],'failed');self.assertFalse(s.api_calibrated)
 def test_requires_every_confirmation(self):
  s=session()
  with self.assertRaises(ValueError):s.begin_calibration(dict(confirm_hoop_removed=True,confirm_foot_raised=True),100)
  self.assertIsNone(s.api_transfer)
 def test_busy(self):
  s=session();s.owner=(('192.0.2.207',8889),'phone');s.owner_seen=100
  with self.assertRaises(ValueError):s.begin_calibration(self.CONF,100)
 def test_unknown_preflight_packet_aborts(self):
  s=session();s.begin_calibration(self.CONF,100);s.tick(100)
  self.assertFalse(s.on_back(s.peer,frame(0x99),100.1))
  self.assertEqual(s.api_result['state'],'failed')
 def test_timeout_never_resends(self):
  s=session();s.begin_calibration(self.CONF,100);s.tick(100)
  s.on_back(s.peer,frame(0x1f,b'\0'),100.1);s.on_back(s.peer,frame(0x19,struct.pack('<I',0)),100.2)
  self.assertFalse(s.tick(111))
  self.assertEqual(s.api_result['state'],'failed');self.assertIsNone(s.api_transfer)

