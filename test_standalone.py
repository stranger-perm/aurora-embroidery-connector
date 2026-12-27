import unittest
from standalone import LocalSession, private_address
from test_api_gateway import session, DATA, CONF
from persistent_transparent import PHONE
class LocalTests(unittest.TestCase):
    def test_local_motion_disabled(self):
        s=LocalSession('10.0.0.1','10.0.0.2','00:00:00:00:00:00','10.0.0.1','{00000000-0000-4000-8000-000000000000}',[PHONE[0]])
        with self.assertRaises(ValueError):s.begin_upload(DATA,CONF,100)
        self.assertEqual(s.on_front(PHONE,b'anything',100),[])
    def test_activity_guard(self):
        s=LocalSession('10.0.0.1','10.0.0.2','00:00:00:00:00:00','10.0.0.1','{00000000-0000-4000-8000-000000000000}',[PHONE[0]],enable_motion=True)
        s.last_activity=99
        with self.assertRaises(ValueError):s.check_motion(100)
        s.check_motion(110)
    def test_private_only(self):
        self.assertEqual(private_address('10.0.0.2'),'10.0.0.2')
        with self.assertRaises(Exception):private_address('8.8.8.8')

