import json, tempfile, threading, unittest, urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
import app
from engine import detect, validate_events, analyze_email
ROOT=Path(__file__).resolve().parents[1]
class SOC(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(); self.old=app.DB; app.DB=Path(self.tmp.name)/'test.db'; app.initialize(); self.events=json.loads((ROOT/'data/sample_logs.json').read_text())
 def tearDown(self): app.DB=self.old; self.tmp.cleanup()
 def test_demo_rules(self): self.assertEqual({x['rule'] for x in detect(validate_events(self.events))},{'AUTH-01','AUTH-02','END-01','END-02','NET-01'})
 def test_four_failures_no_alert(self): self.assertEqual(detect(self.events[:4]),[])
 def test_time_window(self):
  data=[dict(e) for e in self.events[:5]]; data[-1]['timestamp']='2026-11-30T10:20:00Z'; self.assertEqual(detect(data),[])
 def test_normal_no_alert(self): self.assertEqual(detect([e for e in self.events if e['event_type']=='normal']),[])
 def test_ingest_idempotent(self):
  self.assertEqual(app.ingest(self.events),{'new_events':15,'new_alerts':5}); self.assertEqual(app.ingest(self.events),{'new_events':0,'new_alerts':0})
 def test_case_workflow(self):
  app.ingest(self.events); a=app.get_alerts()[0]; app.update(a['id'],'Escalated','Reviewed synthetic evidence; escalation requested.'); self.assertEqual(app.history(a['id'])[-1]['status'],'Escalated'); self.assertIn('Escalated',app.csv_report()); app.ingest(self.events); self.assertEqual(next(x for x in app.get_alerts() if x['id']==a['id'])['status'],'Escalated')
 def test_email(self):
  r=analyze_email((ROOT/'data/sample.eml').read_text()); self.assertEqual(r['risk'],'High'); self.assertGreaterEqual(len(r['indicators']),3)
 def test_invalid(self):
  with self.assertRaises(ValueError): validate_events([{}])
  with self.assertRaises(ValueError): app.update('missing','New','')
 def test_http_assets_and_csp(self):
  srv=ThreadingHTTPServer(('127.0.0.1',0),app.Handler); port=srv.server_address[1]
  t=threading.Thread(target=srv.serve_forever,daemon=True); t.start()
  try:
   with urllib.request.urlopen(f'http://127.0.0.1:{port}/') as r:
    self.assertEqual(r.status,200); self.assertIn('favicon.svg',r.read().decode('utf-8'))
    self.assertIn("default-src 'self'",r.headers.get('Content-Security-Policy',''))
   with urllib.request.urlopen(f'http://127.0.0.1:{port}/favicon.svg') as r:
    self.assertEqual(r.status,200); self.assertIn('image/svg+xml',r.headers.get('Content-Type',''))
    self.assertIn('<svg',r.read().decode('utf-8'))
  finally:
   srv.shutdown(); srv.server_close()
if __name__=='__main__': unittest.main()
