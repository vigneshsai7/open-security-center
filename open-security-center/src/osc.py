"""Open Security Center (OSC) - global security intelligence engine."""
import argparse,json,os,re,time,urllib.request,xml.etree.ElementTree as ET
from collections import Counter
FEEDS=[("BBC World","https://feeds.bbci.co.uk/news/world/rss.xml"),("Al Jazeera","https://www.aljazeera.com/xml/rss/all.xml"),("CISA","https://www.cisa.gov/cybersecurity-advisories/all.xml"),("USGS","https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/4.5_day.atom")]
CAT={"earthquake":"Crisis","flood":"Crisis","fire":"Crisis","protest":"Physical","war":"Geopolitical","attack":"Geopolitical","election":"Geopolitical","ransomware":"Cyber","phishing":"Cyber","malware":"Cyber","vulnerability":"Cyber","breach":"Cyber","travel":"Travel","airport":"Travel","flight":"Travel"}
REGION={"india":"India","chennai":"India","china":"China","russia":"Russia","ukraine":"Europe","israel":"Middle East","gaza":"Middle East","iran":"Middle East","japan":"Japan","philippines":"Philippines","united states":"USA","america":"USA","pakistan":"Pakistan","bangladesh":"Bangladesh"}
MITRE={"phishing":"T1566 Phishing","ransomware":"T1486 Data Encrypted for Impact","malware":"T1204 User Execution","brute force":"T1110 Brute Force","credential":"T1078 Valid Accounts"}
def classify(text):
 t=text.lower()
 cat=next((v for k,v in CAT.items() if re.search(r"\b"+re.escape(k)+r"\b",t)),"Geopolitical")
 reg=next((v for k,v in REGION.items() if re.search(r"\b"+re.escape(k)+r"\b",t)),"Global")
 return cat,reg
def extract_iocs(text):
 return sorted(set(re.findall(r"CVE-\d{4}-\d+|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[a-fA-F0-9]{64}\b",text,re.I)))
def enrich(e):
 text=(e.get("title","")+" "+e.get("summary",""))
 e["category"],e["region"]=classify(text)
 sev=5 if any(k in text.lower() for k in ["attack","earthquake","ransomware","killed","explosion"]) else 4 if any(k in text.lower() for k in ["protest","flood","breach","war"]) else 3
 e["severity"]=sev; e["risk"]=round(sev*4*0.85,1) if sev>=4 else round(sev*3*0.75,1)
 e["escalate"]=e["risk"]>=12; e["mitre"]=[v for k,v in MITRE.items() if k in text.lower()]; e["iocs"]=extract_iocs(text)
 e["action"]="Validate with second source; notify regional security lead; check travelers/employees in area; update situational board." if e["escalate"] else "Monitor; include in next brief if trend continues."
 return e
def fetch_live(limit=8):
 out=[]
 for name,url in FEEDS:
  try:
   req=urllib.request.Request(url,headers={"User-Agent":"OpenSecurityCenter/1.0"})
   root=ET.fromstring(urllib.request.urlopen(req,timeout=10).read())
   items=list(root.iter("item"))[:limit]+list(root.iter("{http://www.w3.org/2005/Atom}entry"))[:limit]
   for it in items:
    title=(it.findtext("title") or it.findtext("{http://www.w3.org/2005/Atom}title") or "").strip()
    if title: out.append({"title":title,"summary":(it.findtext("description") or "")[:300],"source":name})
  except Exception as ex: print(f"[OSC] feed skipped {name}: {ex}")
 return out
def make_brief(events):
 ev=sorted([enrich(dict(e)) for e in events],key=lambda x:-x["risk"])
 L=["# OSC Tactical & Strategic Intelligence Brief","","**Events assessed:** "+str(len(ev))+" | **Escalations:** "+str(sum(e["escalate"] for e in ev)),"","## Executive Summary",f"Highest risk: **{ev[0]['title']}** ({ev[0]['region']} / {ev[0]['category']}, risk {ev[0]['risk']})",f"By region: {dict(Counter(e['region'] for e in ev))}",f"By category: {dict(Counter(e['category'] for e in ev))}","","## Priority Events"]
 for e in ev:
  L+=[f"### [{e['category']}] {e['title']}","- Source / Region / Risk: "+e.get("source","Sample")+" / "+e["region"]+" / "+str(e["risk"])+" | Escalate: "+str(e["escalate"]),"- MITRE: "+", ".join(e["mitre"] or ["-"])+" | IOCs: "+", ".join(e["iocs"] or ["-"]),"- Recommended action: "+e["action"],""]
 L+=["## Shift Handover","Unresolved escalations above require follow-up next shift. Confirm traveler status and stakeholder notification before handover.",""]
 return "\n".join(L),ev
def run(events,out="reports/brief.md"):
 txt,ev=make_brief(events); os.makedirs(os.path.dirname(out) or ".",exist_ok=True); os.makedirs("data",exist_ok=True); open(out,"w").write(txt)
 json.dump(ev,open("data/live_events.json","w"),indent=2)
 json.dump([e for e in ev if e["escalate"]],open("reports/alerts.json","w"),indent=2)
 print(f"[OSC] {len(ev)} events, {sum(e['escalate'] for e in ev)} escalations -> {out}"); return ev
if __name__=="__main__":
 a=argparse.ArgumentParser(prog="osc");a.add_argument("--live",action="store_true");a.add_argument("--poc",action="store_true");a.add_argument("--watch",type=int,default=0);a.add_argument("--input",default="data/sample_events.json");a.add_argument("--out",default="reports/brief.md");x=a.parse_args()
 while True:
  data=fetch_live() if x.live else []
  if not data: data=json.load(open(x.input)); print("[OSC] using sample data (offline/demo)")
  run(data,x.out)
  if x.poc: print("[OSC] POCs: see poc/ folder, brief generated as proof")
  if not x.watch: break
  time.sleep(x.watch)
