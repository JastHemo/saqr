import json, time, sys
import saqr_net as sn
from saqr import *
from saqr_trust import *
import saqr_trust as st
out=[]
def expect(name, fn, word):
    try: fn(); r="ACCEPTED"
    except SAQRError as e: r=str(e)
    except KeyError as e: r="KeyError "+str(e)
    ok=(word in r); out.append((name,ok,r)); print("PASS" if ok else "FAIL",name,"->",r)
ta=CheckedTA(8400); T="http://127.0.0.1:8400"
B=TrustNode("agent-B",T,8401); A=TrustNode("agent-A",T,8402); u="http://127.0.0.1:8401"
p=A.discover(u); assert A.connect_task(u,p,"hello",True)=="done: hello"; print("PASS honest registration, handshake, task")
def raw(card_url,name="agent-B",steal=None,sig=True,serve=None):
    """Mallory registers with a card that names card_url"""
    card={"name":name,"url":card_url}; m=Agent.__new__(Agent)
    m._kem_sk=mlkem.MLKEM768PrivateKey.generate(); m._sig_gk=mldsa.MLDSA65PrivateKey.generate()
    pk=steal or m._kem_sk.public_key().public_bytes_raw(); vk=m._sig_gk.public_key().public_bytes_raw()
    m.cred=Credential(name,card_hash(card),pk,vk,0)
    if serve is not None: serve["card"]=card
    ch=sn.http("POST",T+"/register/begin",{"agent_id":name,"card":card,"kem_pk":sn.b64(pk),"sig_vk":sn.b64(vk)})
    pr,tok=prove(m,ch)
    if serve is not None: serve["tok"]=tok
    if not sig: pr["sig"]=sn.b64(bytes(3309))
    return sn.http("POST",T+"/register/finish",pr)
S={}; sn.serve({("GET",CHALLENGE):lambda _:{"token":sn.b64(S["tok"])},("GET",CARD):lambda _:S["card"]},8403); mal="http://127.0.0.1:8403"
expect("R1 register a card for a domain Mallory does not control",lambda:raw(u),"domain check failed")
expect("R2 register B's public key as her own",lambda:raw(mal,"mallory",steal=B.agent.cred.kem_pk,serve=S),"ML-KEM private key")
expect("R3 register without the signing key",lambda:raw(mal,"mallory",sig=False,serve=S),"ML-DSA private key")
expect("R4 take B's name from her own domain",lambda:raw(mal,"agent-B",serve=S),"name belongs")
expect("(control) Mallory registers honestly as herself",lambda:raw(mal,"mallory",serve=S),"ACCEPTED")
# revocation
old=ta.status; ta.revoke(A.agent.cred)
assert A.send_task(u,"x")=="done: x"; print("note: before B refreshes its list, A's session still works")
B.refresh_status()
expect("V1 task in a running session after revocation",lambda:A.send_task(u,"x"),"unknown session")
expect("V2 new handshake by a revoked initiator, full credential",lambda:A.connect_task(u,p,"x",True),"revoked")
expect("V3 new handshake by a revoked initiator, cached credential",lambda:A.connect_task(u,p,"x",False),"revoked")
C=TrustNode("agent-C",T,8404); q=C.discover(u); assert C.connect_task(u,q,"y",True)=="done: y"
ta.revoke(B.agent.cred); C.refresh_status()
expect("V4 initiator refuses a revoked responder",lambda:C.connect_task(u,q,"y"),"revoked")
expect("V5 discovery of a revoked agent",lambda:C.discover(u),"revoked")
expect("V6 replay of an older status list",lambda:C.accept_status(old),"older")
bad=dict(ta.status,revoked=[]); expect("V7 status list with entries removed",lambda:C.accept_status(bad),"signature invalid")
C.status=dict(C.status,next=int(time.time())-1); D=TrustNode("agent-D",T,8405); du="http://127.0.0.1:8405"
expect("V8 no current status list",lambda:C.discover(du),"no current status list")
json.dump(out,open("trust_tests.json","w"),indent=1)
# cost
import statistics as s2
def t(f,n=300):
    x=[]
    for _ in range(n): a=time.perf_counter(); f(); x.append((time.perf_counter()-a)*1e3)
    return round(s2.mean(x),4)
C.refresh_status(); c=D.agent.cred
for n in (0,1000,10000):
    s=dict(serial=1,issued=1,next=2**40,revoked=sorted(os.urandom(32) for _ in range(n))); s["sigma"]=ta._gk.sign(status_bytes(s))
    print("list with",n,"entries:",len(status_bytes(s))+3309,"bytes; verify",t(lambda:verify_status(s,ta.vk)),"ms")
C._revoked=set(os.urandom(32) for _ in range(10000)); print("check of one credential, 10000 revoked:",t(lambda:C.check(c),3000),"ms")
n=[0]
def reg(): D.register()
print("checked registration, one host:",t(reg,100),"ms")
print("all pass:",all(o[1] for o in out),len(out))
