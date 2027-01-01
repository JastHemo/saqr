import time,json
import saqr_net as sn
from saqr import *
from saqr_ext import ExtNode
sn.run_ta(8300); ta="http://127.0.0.1:8300"
B=sn.AgentNode("agent-B",ta,8301); A=sn.AgentNode("agent-A",ta); burl="http://127.0.0.1:8301"; log=[]
def fwd(path):
    def f(req):
        r=sn.http("POST",burl+path,req); log.append(json.dumps(req)+json.dumps(r)); return r
    return f
sn.serve({("GET","/.well-known/agent.json"):lambda _:sn.http("GET",burl+"/.well-known/agent.json"),**{("POST",p):fwd(p) for p in("/saqr/m1","/saqr/m3","/a2a")}},8302)
m="http://127.0.0.1:8302"; p=A.discover(m); A.connect(m,p); r=A.send_task(m,"secret-task-text")
import base64; needle=b"secret-task-text"
seen=any(needle in x.encode() or any(needle in base64.b64decode(t+"==") for t in __import__("re").findall(r'"([A-Za-z0-9+/=]{24,})"',x)) for x in log)
print("relay: completed with",p,"| reply:",r,"| text visible to relay:",seen,"| messages seen",len(log))
T=TrustAnchor(); a,b=Agent("a",{},T),Agent("b",{},T); a.discover(b.card,b.cred); b.discover(a.card,a.cred); a.cred.exp=int(time.time())-10
try: handshake(a,b,False); print("saqr.py, expired cached credential: ACCEPTED")
except SAQRError as e: print("rejected",e)
B2=ExtNode("B2",ta,8303); A2=ExtNode("A2",ta); u="http://127.0.0.1:8303"; q=A2.discover(u); print(A2.connect_task(u,q,"x",True))
B2.agent.trusted["A2"].exp=int(time.time())-10
try: A2.connect_task(u,q,"x"); print("ext: ACCEPTED")
except SAQRError as e: print("ext: rejected:",e)
r=sn.http
A3=ExtNode("A3",ta); A3.discover(u); m1,st=A3.agent.initiate(q,True); h=sn.http("POST",u+"/saqr/m1",sn.m1_to_json(m1))
try: sn.http("POST",u+"/saqr/m3t",{"handle":h["handle"],"mac_a":sn.b64(b"0"*32),"rpc":{"method":"message/send","id":1,"params":{"saqr":{"ctr":1,"ct":""}}}}); print("ACCEPTED")
except SAQRError as e: print("task with forged M3: rejected:",e)
