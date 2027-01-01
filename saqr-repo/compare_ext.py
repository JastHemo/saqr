
import time,json,os,statistics as st,random,struct
from cryptography.hazmat.primitives.asymmetric import mldsa,mlkem,x25519
import baselines as b
from saqr import *
class Hyb:
    def __init__(s): s.k,s.x=b._MLKEM(),b._X25519()
    def gen_a(s):
        a,b_=s.k.gen_a(),s.x.gen_a(); return (a[0],b_[0]),a[1]+b_[1]
    def resp(s,p):
        a,b_=s.k.resp(p[:1184]),s.x.resp(p[1184:]); return a[0]+b_[0],a[1]+b_[1]
    def fin(s,k,p): return s.k.fin(k[0],p[:1088])+s.x.fin(k[1],p[1088:])
def b4(): return b._sigma(b._dsa_a.sign,lambda s,m:b._dsa_a.public_key().verify(s,m),b._dsa_b.sign,lambda s,m:b._dsa_b.public_key().verify(s,m),Hyb())
ta=TrustAnchor(); A,B=Agent("agent-A",{"d":"a"},ta),Agent("agent-B",{"d":"b"},ta); A.discover(B.card,B.cred); B.discover(A.card,A.cred)
F={"ecdsa":b.b1_ecdsa,"rsa":b.b2_rsa,"pq_signed":b.b3_pq_signed,"pq_signed_hybrid":b4,"saqr":lambda:handshake(A,B,False),"saqr_first":lambda:handshake(A,B,True)}
out={}
for k in random.sample(list(F),len(F)):
    for _ in range(20): F[k]()
    t=[]
    for _ in range(300):
        q=time.perf_counter(); F[k](); t.append((time.perf_counter()-q)*1e3)
    out[k]=[st.mean(t),st.median(t),st.stdev(t)]
_,_,l=b4(); out["hybrid_bytes"]=b.wire_bytes(l)
# delegation chains: time per chain length, and bytes of token+signature+credential
ag=[Agent(f"agent-{i}",{"d":str(i)},ta) for i in range(6)]
def chain(h):
    c,par=[],None; now=int(time.time())
    for i in range(h):
        t={"tid":f"t{i}","h_from":ag[i].cred.card_hash.hex(),"h_to":ag[i+1].cred.card_hash.hex(),"scope":["read:reports","redelegate"],"exp":now+300}
        if par: t["parent"]=H(par).hex()
        par=ag[i].sign_delegation(t); c.append((t,par,ag[i].cred))
    return c
out["chain"]={}
for h in (1,2,3,4,5):
    c=chain(h); s=[];v=[]
    for _ in range(200):
        q=time.perf_counter(); chain(h); s.append((time.perf_counter()-q)*1e3)
        q=time.perf_counter(); verify_chain(c,ta.vk,ag[h].cred); v.append((time.perf_counter()-q)*1e3)
    out["chain"][h]=[st.mean(s),st.mean(v),sum(len(canonical(t))+len(g) for t,g,_ in c),sum(len(canonical(t))+len(g)+len(x.to_bytes()) for t,g,x in c)]
print(json.dumps(out))
