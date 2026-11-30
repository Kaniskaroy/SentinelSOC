"""Deterministic defensive detection on synthetic or authorized event records."""
import hashlib
from collections import defaultdict, deque
from datetime import datetime
from email import policy
from email.parser import Parser
from email.utils import parseaddr
from urllib.parse import urlsplit
import re

RULES = {
    'AUTH-01': ('High', 'Repeated authentication failures', 'Review source IP, account and authentication history; escalate if unauthorized.', 'T1110'),
    'END-01': ('High', 'Suspicious process flagged by endpoint source', 'Validate process path, parent and signature against baseline; escalate if unexplained.', 'T1059'),
    'END-02': ('High', 'Malware detection reported', 'Review detection evidence and endpoint context; request authorized containment.', ''),
    'NET-01': ('Medium', 'Blocked outbound connection', 'Review destination, firewall policy and related endpoint activity.', ''),
    'AUTH-02': ('High', 'Successful login after repeated failures', 'Verify account owner, source and session activity; escalate if unauthorized.', 'T1110'),
}
ALLOWED = {'login_failed','login_success','process_flagged','malware_detected','outbound_blocked','normal'}

def validate_events(events):
    if not isinstance(events,list) or len(events)>2000: raise ValueError('Expected JSON array of up to 2,000 events.')
    out=[]
    for e in events:
        if not isinstance(e,dict): raise ValueError('Each event must be an object.')
        fields=('id','timestamp','host','source_ip','user','event_type','detail')
        if any(not isinstance(e.get(k),str) or len(e[k])>1000 for k in fields): raise ValueError('Every event requires string fields: '+', '.join(fields))
        if not all(e[k].strip() for k in ('id','timestamp','host','event_type')): raise ValueError('id, timestamp, host and event_type must not be empty.')
        if e['event_type'] not in ALLOWED: raise ValueError('Unknown event_type: '+e['event_type'])
        dt=datetime.fromisoformat(e['timestamp'].replace('Z','+00:00'))
        if dt.tzinfo is None: raise ValueError('Timestamp must include timezone.')
        out.append({k:e[k] for k in fields})
    return out

def alert(rule, events):
    severity,title,action,attack=RULES[rule]
    e=events[-1]; ids=[v['id'] for v in events]
    return dict(id=hashlib.sha256((rule+'|'+ '|'.join(ids)).encode()).hexdigest()[:18],rule=rule,severity=severity,title=title,host=e['host'],source_ip=e['source_ip'],user=e['user'],timestamp=e['timestamp'],evidence=events,recommendation=action,attack=attack)

def detect(events):
    seen=set(); windows=defaultdict(deque); results=[]
    ordered=sorted(events,key=lambda e: (datetime.fromisoformat(e['timestamp'].replace('Z','+00:00')),e['id']))
    for e in ordered:
        if e['id'] in seen: continue
        seen.add(e['id']); kind=e['event_type']; key=(e['host'],e['source_ip'],e['user']); now=datetime.fromisoformat(e['timestamp'].replace('Z','+00:00')).timestamp(); q=windows[key]
        while q and now-q[0][0]>300: q.popleft()
        if kind=='login_failed':
            q.append((now,e))
            if len(q)==5: results.append(alert('AUTH-01',[v[1] for v in q]))
        elif kind=='login_success':
            if len(q)>=5: results.append(alert('AUTH-02',[v[1] for v in q]+[e]))
            q.clear()
        elif kind in ('process_flagged','malware_detected','outbound_blocked'):
            results.append(alert({'process_flagged':'END-01','malware_detected':'END-02','outbound_blocked':'NET-01'}[kind],[e]))
    return results

def analyze_email(raw):
    if not isinstance(raw,str) or len(raw)>50000: raise ValueError('Provide email source text, at most 50,000 characters.')
    msg=Parser(policy=policy.default).parsestr(raw)
    sender=parseaddr(str(msg.get('From','')))[1]; reply=parseaddr(str(msg.get('Reply-To','')))[1]
    subject=str(msg.get('Subject','')); indicators=[]
    if sender and reply and sender.rsplit('@',1)[-1].lower()!=reply.rsplit('@',1)[-1].lower(): indicators.append('From and Reply-To domains differ')
    auth=str(msg.get('Authentication-Results','')).lower()
    if re.search(r'\b(?:spf|dkim|dmarc)\s*=\s*fail\b',auth): indicators.append('Email header reports an authentication failure (not independently verified)')
    body='\n'.join(str(p.get_payload(decode=False)) for p in msg.walk() if p.get_content_type() in ('text/plain','text/html') and not p.is_multipart())
    if re.search(r'\b(urgent|verify|password|suspend|immediately)\b',subject+' '+body,re.I): indicators.append('Urgency or credential-related language')
    urls=list(dict.fromkeys(re.findall(r'https?://[^\s<>"\']+',body)))[:20]
    if any(urlsplit(u).scheme=='http' for u in urls): indicators.append('Unencrypted HTTP link present')
    attachments=[p.get_filename() for p in msg.walk() if p.get_filename()]
    if any(str(a).lower().endswith(('.exe','.js','.vbs','.scr','.bat','.cmd','.ps1')) for a in attachments): indicators.append('Potentially risky attachment extension')
    return {'subject':subject,'sender':sender,'reply_to':reply,'indicators':indicators,'urls':urls,'attachments':attachments,'risk':'High' if len(indicators)>=3 else 'Medium' if indicators else 'Low','note':'Heuristic review only; indicators are not proof. URLs and attachments are never opened.'}
