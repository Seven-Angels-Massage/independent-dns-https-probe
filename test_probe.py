import unittest, uuid
import probe
def request():
    return {'challenge':str(uuid.uuid4()),'zone':'example.com','authority_groups':[{'names':['a.iana-servers.net','b.iana-servers.net'],'resolver':'independent'}],'hosts':[{'hostname':'example.com','path':'/','method':'HEAD','resolver':'independent','contains':''}],'route':None}
class Tests(unittest.TestCase):
    def test_valid(self):self.assertEqual(probe.validate(request())[0],'example.com.')
    def test_bounded_and_no_private_address(self):
        self.assertFalse(probe.valid_ip('127.0.0.1'));self.assertFalse(probe.valid_ip('192.168.0.1'))
        for host in ['https://example.com','127.0.0.1','localhost','foo..example.com']:
            with self.assertRaises(ValueError):probe.hostname(host)
        r=request();r['hosts'][0]['path']='//evil.example/'
        with self.assertRaises(ValueError):probe.validate(r)
        r=request();r['hosts'][0]['path']='/\nHost: evil.example'
        with self.assertRaises(ValueError):probe.validate(r)
    def test_actual_authority_required(self):
        rq=request();zone='example.com.';names=['a.iana-servers.net.','b.iana-servers.net.']
        def ask(server,name,kind,auth=False):
            if not auth:return {'aa':False,'rows':[('answer',name,60,'a',('8.8.4.4',))]}
            if kind=='NS':return {'aa':True,'rows':[('answer',zone,60,'ns',(x,)) for x in names]}
            return {'aa':False,'rows':[('answer',zone,60,'soa',('a.','b.','1','2','3','4','5'))]}
        o=probe.observe(rq,ask=ask,https=lambda h,ips:True,clock=lambda:10)
        self.assertEqual(o['authority_groups_ok'],[False])
        self.assertEqual(o['https_ok'],[True])
    def test_fallback(self):
        calls=[]
        def ask(s,n,k,a):
            calls.append(s)
            if s==probe.CLOUDFLARE:return None
            return {'aa':False,'rows':[('answer',n,60,'a',('8.8.4.4',))]}
        self.assertEqual(probe.resolve('example.com.','alternate',ask),(['8.8.4.4'],True))
        self.assertIn(probe.OPENDNS,calls)
if __name__=='__main__':unittest.main()
