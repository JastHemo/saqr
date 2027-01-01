/* Emulated link between two veth ends: fixed one-way delay, rate limit and
   independent random loss per direction, on whole Ethernet frames.
   usage: link IF0 IF1 delay_us rate_kbit loss_percent seed */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>
#include <time.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#define Q 65536
typedef struct{long long due;int len;unsigned char*b;}P;
static P q[2][Q];static unsigned h[2],t[2];static long long fr[2];
static long long now(){struct timespec s;clock_gettime(CLOCK_MONOTONIC,&s);return s.tv_sec*1000000000LL+s.tv_nsec;}
static int op(char*n){int s=socket(AF_PACKET,SOCK_RAW,htons(ETH_P_ALL));struct sockaddr_ll a={0};a.sll_family=AF_PACKET;a.sll_protocol=htons(ETH_P_ALL);a.sll_ifindex=if_nametoindex(n);int o=1;
 if(bind(s,(void*)&a,sizeof a)){perror("bind");exit(1);}setsockopt(s,SOL_PACKET,23/*PACKET_IGNORE_OUTGOING*/,&o,sizeof o);int z=1<<23;setsockopt(s,SOL_SOCKET,SO_RCVBUFFORCE,&z,sizeof z);return s;}
int main(int c,char**v){int s[2]={op(v[1]),op(v[2])};long long d=atoll(v[3])*1000,r=atoll(v[4]);double L=atof(v[5])/100;srand48(atol(v[6]));prctl(PR_SET_TIMERSLACK,1);
 struct pollfd p[2]={{s[0],POLLIN,0},{s[1],POLLIN,0}};static unsigned char b[70000];puts("up");fflush(stdout);
 for(;;){long long n=now(),w=1000000000LL;for(int i=0;i<2;i++)if(h[i]!=t[i]){long long x=q[i][h[i]%Q].due-n;if(x<w)w=x;}if(w<0)w=0;struct timespec ts={w/1000000000,w%1000000000};ppoll(p,2,&ts,0);
  for(int i=0;i<2;i++)for(;;){int l=recv(s[i],b,sizeof b,MSG_DONTWAIT);if(l<=0)break;if(l>1514)fprintf(stderr,"big %d\n",l);if(L>0&&drand48()<L)continue;if(t[i]-h[i]>=Q)continue;n=now();if(fr[i]<n)fr[i]=n;fr[i]+=r?l*8LL*1000000/r:0;P*e=&q[i][t[i]++%Q];e->due=fr[i]+d;e->len=l;e->b=malloc(l);memcpy(e->b,b,l);}
  n=now();for(int i=0;i<2;i++)while(h[i]!=t[i]&&q[i][h[i]%Q].due<=n){P*e=&q[i][h[i]++%Q];if(send(s[!i],e->b,e->len,0)<0)perror("send");free(e->b);}
 }}
