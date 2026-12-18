from src.osc import enrich,make_brief,extract_iocs
def test_escalation():
 e=enrich({'title':'Earthquake attack in Japan','summary':''}); assert e['escalate'] and e['region']=='Japan'
def test_ioc(): assert 'CVE-2026-1234' in extract_iocs('x CVE-2026-1234')
def test_brief():
 txt,ev=make_brief([{'title':'phishing malware India','summary':'','source':'test'}]); assert 'Executive Summary' in txt
