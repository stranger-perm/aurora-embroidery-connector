import struct,unittest
from gateway import frame
from api_gateway import validate_design,ApiSession,decode_settings
from test_api_gateway import DATA,CONF,session
def large():
 d=bytearray(DATA)
 struct.pack_into('<hh',d,44,1800,1200)
 return bytes(d)
class BigHoop(unittest.TestCase):
 def test_hoop1(self):
  s=session();s.begin_upload(large(),CONF,100)
  self.assertEqual(s.tick(100)[0][2],frame(0x1e,b'\4'))
  self.assertEqual(s.on_back(s.peer,frame(0x1f,b'\0'),100.1)[0][2],frame(0x18))
  self.assertEqual(s.on_back(s.peer,frame(0x19,struct.pack('<I',1)),100.2)[0][2],frame(0x24,b'\1'))
 def test_hoop2_rejected_for_large(self):
  s=session();s.begin_upload(large(),CONF,100);s.tick(100);s.on_back(s.peer,frame(0x1f,b'\0'),100.1)
  self.assertFalse(s.on_back(s.peer,frame(0x19,struct.pack('<I',2)),100.2))
  self.assertEqual(s.api_result['error'],'hoop_mismatch')
 def test_settings_ack_and_no_other_bits(self):
  from api_gateway import jump_trim_settings
  p=jump_trim_settings(bytes.fromhex('CD06'),6)
  self.assertEqual(p,bytes.fromhex('DB06'))
  s=session();s.begin_upload(large(),CONF,100,settings_payload=p);s.tick(100);s.on_back(s.peer,frame(0x1f,b'\0'),100.1)
  self.assertEqual(s.on_back(s.peer,frame(0x19,struct.pack('<I',1)),100.2)[0][2],frame(0x26,p))
  self.assertEqual(s.on_back(s.peer,frame(0x27),100.3)[0][2],frame(0x24,b'\1'))
  self.assertEqual(s.api_result['settings_acknowledged'],'DB06')
 def test_settings_timeout_no_prepare(self):
  s=session();s.begin_upload(large(),CONF,100,settings_payload=bytes.fromhex('DB06'));s.tick(100);s.on_back(s.peer,frame(0x1f,b'\0'),100.1);s.on_back(s.peer,frame(0x19,struct.pack('<I',1)),100.2)
  self.assertFalse(s.tick(110));self.assertEqual(s.api_result['state'],'failed')

