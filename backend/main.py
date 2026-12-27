import os,csv,io,json,hmac,hashlib,time,random,secrets
from pathlib import Path
from typing import Literal
from dotenv import load_dotenv
from fastapi import FastAPI,Depends,HTTPException,Header,Response
from pydantic import BaseModel,Field
from sqlalchemy import create_engine,text
from fpdf import FPDF
load_dotenv()
HERE=Path(__file__).parent
db=create_engine(os.getenv("DATABASE_URL",f"sqlite:///{HERE/'soc360.db'}"))
SECRET=os.getenv("SECRET_KEY") or secrets.token_hex(32)
DEFAULTS=dict(ack_minutes=30,resolve_minutes=240,w_resolution=30,w_response=25,w_overdue=25,w_handling=20)
def q(sql,**p):
    with db.begin() as c:
        r=c.execute(text(sql),p)
        return [dict(x._mapping) for x in r] if r.returns_rows else r.lastrowid
def pw(p,salt=None):
    salt=salt or secrets.token_hex(16)
    return salt+"$"+hashlib.pbkdf2_hmac("sha256",p.encode(),salt.encode(),200000).hex()
def priority(sev,desc):
    s={"Critical":80,"High":60,"Medium":40,"Low":20}[sev]; why=[f"{sev} severity (+{s})"]
    hit=[k for k in ("sqlmap","hydra","passwd","drop table","union select") if k in desc.lower()]
    if hit: s+=15; why.append(f"attack indicator '{hit[0]}' (+15)")
    p="Critical" if s>=80 else "High" if s>=60 else "Medium" if s>=40 else "Low"
    return p,"Rule-based: "+", ".join(why)+f" = {s}"
def notify(msg,key=None,user=None):
    if key and q("select 1 x from notifications where key=:k",k=key): return
    q("insert into notifications(message,key,user_id,created,is_read) values(:m,:k,:u,:t,0)",m=msg,k=key,u=user,t=time.time())
def add_alert(name,desc,sev,received,analyst=None,status="New",ack=None,res=None,source="manual"):
    p,why=priority(sev,desc)
    return q("insert into alerts(name,description,severity,priority,reason,received,analyst_id,status,ack,resolved,source,updated) values(:n,:d,:s,:p,:w,:r,:a,:st,:k,:x,:src,:u)",n=name,d=desc,s=sev,p=p,w=why,r=received,a=analyst,st=status,k=ack,x=res,src=source,u=time.time())
def init():
    for t in ["users(id integer primary key,name text,email text unique,password text,role text)",
      "alerts(id integer primary key,name text,description text,severity text,priority text,reason text,received real,analyst_id int,status text,ack real,resolved real,source text,updated real)",
      "assignments(id integer primary key,alert_id int,analyst_id int,at real)",
      "notifications(id integer primary key,message text,key text,user_id int,created real,is_read int)",
      "reports(id integer primary key,created real,start real,end real,score real)",
      "settings(k text primary key,v real)"]: q("create table if not exists "+t)
    if q("select 1 x from users limit 1"): return
    mp,ap=os.getenv("DEMO_MANAGER_PASSWORD"),os.getenv("DEMO_ANALYST_PASSWORD")
    if not(mp and ap): raise RuntimeError("Copy .env.example to .env first")
    for n,e,r,p in [("Meera Manager","manager@soc360.local","manager",mp),("Arjun","arjun@soc360.local","analyst",ap),("Divya","divya@soc360.local","analyst",ap),("Kiran","kiran@soc360.local","analyst",ap)]:
        q("insert into users(name,email,password,role) values(:n,:e,:p,:r)",n=n,e=e,p=pw(p),r=r)
    for k,v in DEFAULTS.items(): q("insert into settings values(:k,:v)",k=k,v=v)
    random.seed(7); now=time.time()
    for i,r in enumerate(csv.DictReader(open(HERE/"data/repo_sample.csv"))):
        sev=random.choice(["Critical","High"] if r["threat_label"]=="malicious" else ["Medium","Low"])
        rec=now-(i*.17 if i>5 else i*.02)*86400-600
        st="Resolved" if i>12 else random.choice(["New","In Progress"])
        ack=rec+random.randint(3,50)*60 if st!="New" else None
        res=ack+random.randint(20,300)*60 if st=="Resolved" else None
        add_alert(f"{r['threat_label'].title()} request {r['request_path'][:40]}",f"{r['protocol']} {r['source_ip']} to {r['dest_ip']}, {r['action']}, agent {r['user_agent'][:40]}, path {r['request_path']}",sev,rec,2+i%3,st,ack,res,"repo sample + simulated times")
init()
app=FastAPI(title="SOC360")
def settings(): return {r["k"]:r["v"] for r in q("select * from settings")}
def sign(s): return hmac.new(SECRET.encode(),s.encode(),"sha256").hexdigest()
def user(authorization:str=Header("")):
    try:
        uid,exp,sig=authorization.removeprefix("Bearer ").split(".")
        assert hmac.compare_digest(sig,sign(f"{uid}.{exp}")) and int(exp)>time.time()
        return q("select id,name,role from users where id=:i",i=int(uid))[0]
    except Exception: raise HTTPException(401,"Please sign in")
def manager(u=Depends(user)):
    if u["role"]!="manager": raise HTTPException(403,"Managers only")
    return u
class Login(BaseModel): email:str; password:str
@app.post("/api/login")
def login(b:Login):
    r=q("select * from users where email=:e",e=b.email.lower())
    if not r or not hmac.compare_digest(pw(b.password,r[0]["password"].split("$")[0]),r[0]["password"]): raise HTTPException(401,"Wrong email or password")
    s=f"{r[0]['id']}.{int(time.time())+28800}"
    return {"token":s+"."+sign(s),"user":{k:r[0][k] for k in("id","name","role")}}
def alerts_for(u):
    s,now=settings(),time.time()
    rows=q("select a.*,u.name analyst from alerts a left join users u on u.id=a.analyst_id order by received desc")
    for a in rows:
        over=0
        if not a["ack"] and not a["resolved"]: over=(now-a["received"])/60-s["ack_minutes"]
        if not a["resolved"]: over=max(over,(now-a["received"])/60-s["resolve_minutes"])
        a["overdue"]=round(max(0,over))
        if a["overdue"]: notify(f"Alert #{a['id']} is overdue",f"over-{a['id']}",a["analyst_id"])
    return [a for a in rows if u["role"]=="manager" or a["analyst_id"]==u["id"]]
def metrics(rows):
    s=settings(); avg=lambda x:round(sum(x)/len(x),1) if x else None
    ack=avg([(a["ack"]-a["received"])/60 for a in rows if a["ack"]])
    done=[a for a in rows if a["resolved"]]
    res=avg([(a["resolved"]-a["received"])/60 for a in done]); n=len(rows); od=sum(a["overdue"]>0 for a in rows)
    parts={"resolution":len(done)/n if n else 0,"response":min(1,s["ack_minutes"]/ack) if ack else (1 if ack==0 else 0),
      "overdue":1-od/n if n else 0,"handling":sum((a["resolved"]-a["received"])/60<=s["resolve_minutes"] for a in done)/len(done) if done else 0}
    score=round(sum(parts[k]*s["w_"+k] for k in parts)/sum(s["w_"+k] for k in parts)*100,1) if n else None
    return dict(total=n,critical=sum(a["severity"]=="Critical" for a in rows),pending=n-len(done),resolved=len(done),overdue=od,avg_ack=ack,avg_resolve=res,
      rate=round(len(done)/n*100,1) if n else 0,score=score,parts={k:round(v*100,1) for k,v in parts.items()},
      category=None if score is None else "Good" if score>=75 else "Average" if score>=50 else "Needs Improvement")
def window(u,start,end,analyst): return [a for a in alerts_for(u) if start<=a["received"]<=end and (not analyst or a["analyst_id"]==analyst)]
@app.get("/api/data")
def data(start:float=0,end:float=4e9,analyst:int=0,u=Depends(user)):
    rows=window(u,start,end,analyst)
    people=q("select id,name from users where role='analyst'")
    notes=q("select * from notifications where (:m=1 or user_id=:i) order by created desc limit 100",m=int(u["role"]=="manager"),i=u["id"])
    return dict(alerts=rows,metrics=metrics(rows),analysts=people,notifications=notes,settings=settings(),
      team=[dict(name=p["name"],**metrics([a for a in rows if a["analyst_id"]==p["id"]])) for p in people if u["role"]=="manager" or p["id"]==u["id"]])
Sev=Literal["Critical","High","Medium","Low"]
class Alert(BaseModel):
    name:str=Field(min_length=3,max_length=120); description:str=Field(min_length=3,max_length=1000)
    severity:Sev; priority:Sev|None=None; status:Literal["New","In Progress","Resolved"]="New"; analyst_id:int|None=None
def check(b):
    if b.analyst_id and not q("select 1 x from users where id=:i and role='analyst'",i=b.analyst_id): raise HTTPException(422,"Unknown analyst")
def get(i,u):
    r=q("select * from alerts where id=:i",i=i)
    if not r or(u["role"]!="manager" and r[0]["analyst_id"]!=u["id"]): raise HTTPException(404,"Alert not found")
    return r[0]
def assigned(i,a):
    q("insert into assignments(alert_id,analyst_id,at) values(:i,:a,:t)",i=i,a=a,t=time.time()); notify(f"Alert #{i} assigned to you",user=a)
def save(i,b,old):
    now=time.time()
    ack=None if b.status=="New" else old.get("ack") or now
    res=(old.get("resolved") or now) if b.status=="Resolved" else None
    auto,why=priority(b.severity,b.description)
    p=b.priority or auto
    if p!=auto: why=f"Manual override (rules suggest {auto}). {why}"
    q("update alerts set name=:n,description=:d,severity=:s,priority=:p,reason=:w,status=:st,analyst_id=:a,ack=:k,resolved=:x,updated=:t where id=:i",n=b.name,d=b.description,s=b.severity,p=p,w=why,st=b.status,a=b.analyst_id,k=ack,x=res,t=now,i=i)
    if b.analyst_id and b.analyst_id!=old.get("analyst_id"): assigned(i,b.analyst_id)
    if res and not old.get("resolved"): notify(f"Alert #{i} resolved",user=b.analyst_id)
@app.post("/api/alerts")
def create(b:Alert,u=Depends(user)):
    if u["role"]!="manager": b.analyst_id=u["id"]
    check(b); i=add_alert(b.name,b.description,b.severity,time.time())
    save(i,b,{})
    if b.severity=="Critical": notify(f"Critical alert #{i}: {b.name}",user=b.analyst_id)
    return {"id":i}
@app.put("/api/alerts/{i}")
def edit(i:int,b:Alert,u=Depends(user)):
    old=get(i,u); check(b)
    if u["role"]!="manager": b.analyst_id=old["analyst_id"]
    save(i,b,old); return {"ok":True}
@app.delete("/api/alerts/{i}")
def delete(i:int,u=Depends(manager)):
    get(i,u); q("delete from alerts where id=:i",i=i); return {"ok":True}
@app.post("/api/simulate")
def simulate(u=Depends(manager)):
    return create(Alert(name="SIMULATED demo event",description="Generated by the demo button, not a real security system",severity=random.choice(["Critical","High","Medium","Low"])),u)
@app.post("/api/notifications/read")
def read(u=Depends(user)):
    q("update notifications set is_read=1 where :m=1 or user_id=:i",m=int(u["role"]=="manager"),i=u["id"]); return {"ok":True}
class Settings(BaseModel):
    ack_minutes:float=Field(gt=0); resolve_minutes:float=Field(gt=0)
    w_resolution:float=Field(ge=0); w_response:float=Field(ge=0); w_overdue:float=Field(ge=0); w_handling:float=Field(ge=0)
@app.put("/api/settings")
def put(b:Settings,u=Depends(manager)):
    if b.w_resolution+b.w_response+b.w_overdue+b.w_handling<=0: raise HTTPException(422,"At least one weight must be above 0")
    for k,v in b.model_dump().items(): q("update settings set v=:v where k=:k",v=v,k=k)
    return {"ok":True}
@app.get("/api/report.{kind}")
def report(kind:Literal["csv","pdf"],start:float=0,end:float=4e9,u=Depends(user)):
    rows=window(u,start,end,0); m=metrics(rows)
    q("insert into reports(created,start,end,score) values(:t,:a,:b,:s)",t=time.time(),a=start,b=end,s=m["score"])
    summary=[(k,v) for k,v in m.items() if k!="parts"]+[(f"severity {s}",sum(a["severity"]==s for a in rows)) for s in ["Critical","High","Medium","Low"]]
    for p in q("select id,name from users where role='analyst'"):
        x=metrics([a for a in rows if a["analyst_id"]==p["id"]])
        if x["total"]: summary.append((p["name"],f"{x['total']} alerts, {x['resolved']} resolved, {x['overdue']} overdue"))
    cols=["id","name","severity","priority","status","analyst","overdue","source"]
    if kind=="csv":
        o=io.StringIO(); w=csv.writer(o); w.writerows(summary); w.writerow([]); w.writerow(cols)
        safe=lambda v:"'"+v if isinstance(v,str) and v[:1] in "=+-@" else v
        w.writerows([[safe(a[c]) for c in cols] for a in rows])
        return Response(o.getvalue(),media_type="text/csv")
    f=FPDF(); f.add_page(); f.set_font("Helvetica",size=10)
    enc=lambda s:str(s).encode("latin-1","replace").decode("latin-1")
    for line in ["SOC360 report (includes simulated data)",*[f"{k}: {v}" for k,v in summary],"","Overdue alerts:",*[f"#{a['id']} {a['severity']} {a['analyst']} - {a['overdue']} min" for a in rows if a["overdue"]]]:
        f.cell(0,6,enc(line),new_x="LMARGIN",new_y="NEXT")
    return Response(bytes(f.output()),media_type="application/pdf")
from fastapi.staticfiles import StaticFiles
dist=HERE.parent/"frontend"/"dist"
if dist.is_dir(): app.mount("/",StaticFiles(directory=dist,html=True))
