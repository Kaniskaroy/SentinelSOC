"""Local-only Python HTTP server for a SOC educational lab. No external dependencies."""
import argparse, csv, io, json, sqlite3, threading
from contextlib import contextmanager
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime, timezone
from urllib.parse import urlsplit
from engine import validate_events, detect, analyze_email
ROOT=Path(__file__).resolve().parent
DB=ROOT/'sentinel.db'
STATES={'New','Investigating','Escalated','Closed - Benign','Closed - Confirmed'}
WRITE_LOCK=threading.Lock()

def now(): return datetime.now(timezone.utc).isoformat()
def connect():
    c=sqlite3.connect(DB,timeout=10); c.row_factory=sqlite3.Row; return c

@contextmanager
def db():
    c=connect()
    try:
        with c: yield c
    finally:
        c.close()

def initialize():
    with WRITE_LOCK, db() as c:
        c.executescript('CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, payload TEXT NOT NULL); CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY, payload TEXT NOT NULL, status TEXT NOT NULL, notes TEXT NOT NULL); CREATE TABLE IF NOT EXISTS history(seq INTEGER PRIMARY KEY, alert_id TEXT, at TEXT, status TEXT, notes TEXT);')

def ingest(events):
    events=validate_events(events)
    with WRITE_LOCK, db() as c:
        before=c.execute('SELECT count(*) FROM events').fetchone()[0]
        c.executemany('INSERT OR IGNORE INTO events VALUES(?,?)',[(e['id'],json.dumps(e)) for e in events])
        all_events=[json.loads(r[0]) for r in c.execute('SELECT payload FROM events')]
        before_alerts=c.execute('SELECT count(*) FROM alerts').fetchone()[0]
        for a in detect(all_events):
            cur=c.execute('INSERT OR IGNORE INTO alerts VALUES(?,?,?,?)',(a['id'],json.dumps(a),'New',''))
            if cur.rowcount: c.execute('INSERT INTO history(alert_id,at,status,notes) VALUES(?,?,?,?)',(a['id'],now(),'New','Rule triggered'))
        return {'new_events':len(all_events)-before,'new_alerts':c.execute('SELECT count(*) FROM alerts').fetchone()[0]-before_alerts}

def get_alerts():
    with db() as c:
        a=[{**json.loads(r['payload']),'status':r['status'],'notes':r['notes']} for r in c.execute('SELECT * FROM alerts')]
        return sorted(a,key=lambda x: (x['severity']!='High',x['timestamp']))

def update(aid,status,notes):
    if status not in STATES or not isinstance(notes,str) or not notes.strip() or len(notes)>4000: raise ValueError('Choose a valid status and provide investigation notes (1–4,000 characters).')
    with WRITE_LOCK, db() as c:
        cur=c.execute('UPDATE alerts SET status=?,notes=? WHERE id=?',(status,notes,aid))
        if not cur.rowcount: raise ValueError('Unknown alert.')
        c.execute('INSERT INTO history(alert_id,at,status,notes) VALUES(?,?,?,?)',(aid,now(),status,notes))

def history(aid):
    with db() as c: return [dict(r) for r in c.execute('SELECT at,status,notes FROM history WHERE alert_id=? ORDER BY seq',(aid,))]

def csv_report():
    b=io.StringIO(); fields=['id','rule','severity','title','timestamp','host','source_ip','user','status','notes','recommendation']; w=csv.DictWriter(b,fields,extrasaction='ignore'); w.writeheader()
    def safe(v): return "'"+v if isinstance(v,str) and (v.startswith(('=','+','-','@','\t','\r','\n')) or v.lstrip().startswith(('=','+','-','@'))) else v
    for a in get_alerts(): w.writerow({k:safe(v) for k,v in a.items()})
    return b.getvalue()

class Handler(BaseHTTPRequestHandler):
    def check_request_security(self, check_csrf=False):
        port=self.server.server_port
        host=self.headers.get('Host','').strip().lower()
        if host not in {f'127.0.0.1:{port}',f'localhost:{port}',f'[::1]:{port}'}:
            self.send_data(403,{'error':'Forbidden: invalid Host header.'}); return False
        if check_csrf:
            if self.headers.get('Sec-Fetch-Site','').strip().lower()=='cross-site':
                self.send_data(403,{'error':'Forbidden: cross-site request blocked.'}); return False
            origin=self.headers.get('Origin','').strip().lower()
            if origin and origin not in {f'http://127.0.0.1:{port}',f'http://localhost:{port}',f'http://[::1]:{port}'}:
                self.send_data(403,{'error':'Forbidden: untrusted Origin.'}); return False
        return True
    def send_data(self,status,data,mime='application/json; charset=utf-8',filename=None):
        if not isinstance(data,bytes): data=(json.dumps(data,ensure_ascii=False) if mime.startswith('application/json') else data).encode('utf-8')
        self.send_response(status); self.send_header('Content-Type',mime); self.send_header('Content-Length',str(len(data))); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Referrer-Policy','no-referrer'); self.send_header('Content-Security-Policy',"default-src 'self'; style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        if filename: self.send_header('Content-Disposition',f'attachment; filename="{filename}"')
        self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        p=urlsplit(self.path).path
        if not self.check_request_security(check_csrf=p.startswith('/api/')): return
        if p in ('/','/style.css','/app.js','/favicon.svg'):
            f,m={'/':('index.html','text/html'),'/style.css':('style.css','text/css'),'/app.js':('app.js','text/javascript'),'/favicon.svg':('favicon.svg','image/svg+xml')}[p]; return self.send_data(200,(ROOT/'static'/f).read_bytes(),m+'; charset=utf-8')
        if p=='/api/state':
            with db() as c: count=c.execute('SELECT count(*) FROM events').fetchone()[0]
            return self.send_data(200,{'events':count,'alerts':get_alerts()})
        if p.startswith('/api/history/'): return self.send_data(200,history(p.split('/')[-1]))
        if p=='/api/report.csv': return self.send_data(200,csv_report(),'text/csv; charset=utf-8','incidents.csv')
        if p=='/api/report.json': return self.send_data(200,[{**a,'history':history(a['id'])} for a in get_alerts()],filename='incidents.json')
        if p=='/api/sample-email': return self.send_data(200,{'raw':(ROOT/'data'/'sample.eml').read_text(encoding='utf-8')})
        self.send_data(404,{'error':'Not found'})
    def do_POST(self):
        if not self.check_request_security(check_csrf=True): return
        try:
            if self.headers.get('Content-Type','').split(';')[0].strip().lower()!='application/json': raise ValueError('Content-Type must be application/json.')
            length=int(self.headers.get('Content-Length','0'))
            if not 0<length<=2_000_000: raise ValueError('Invalid request length.')
            body=json.loads(self.rfile.read(length)); p=urlsplit(self.path).path
            if p=='/api/demo': result=ingest(json.loads((ROOT/'data'/'sample_logs.json').read_text(encoding='utf-8')))
            elif p=='/api/ingest': result=ingest(body)
            elif p=='/api/email': result=analyze_email(body['raw'])
            elif p=='/api/triage': update(body['id'],body['status'],body['notes']); result={'ok':True}
            else: return self.send_data(404,{'error':'Not found'})
            self.send_data(200,result)
        except (ValueError,KeyError,TypeError) as e: self.send_data(400,{'error':str(e)})
        except Exception: self.send_data(500,{'error':'Internal error; inspect terminal.'}); raise

if __name__=='__main__':
    parser=argparse.ArgumentParser(); parser.add_argument('--port',type=int,default=8000); args=parser.parse_args(); initialize(); print(f'SentinelSOC: http://127.0.0.1:{args.port}',flush=True); ThreadingHTTPServer(('127.0.0.1',args.port),Handler).serve_forever()
