#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <poll.h>
typedef struct Datagram { int slots[8]; W error; } Datagram;
static int net_result(Guest *g,int v){
    if(v<0)g->net->error=errno==EAGAIN?10035:errno==EADDRINUSE?10048:10022;
    g->r[0]=(W)v;return 1;
}
static int net_fd(Guest *g){
    U n=g->r[1]-1;
    return n<8?g->net->slots[n]-1:-1;
}
static int win_socket(Guest *g){
    if(!g->net||g->r[1]!=2||g->r[2]!=2||(g->r[8]&&g->r[8]!=17))return 0;
    for(W i=0;i<8;i++)if(!g->net->slots[i]){
        int fd=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
        if(fd<0)break;
        g->net->slots[i]=fd+1;g->r[0]=i+1;return 1;
    }
    g->r[0]=~0ULL;g->net->error=10055;return 1;
}
static int win_closesocket(Guest *g){
    if(!g->net||net_fd(g)<0)return 0;
    int fd=net_fd(g);g->net->slots[g->r[1]-1]=0;
    return net_result(g,close(fd));
}
static int ipv4(Guest *g,U p,struct sockaddr_in *a){
    if(!valid(g,p,16)||read_le(g,p,2)!=2)return 0;
    *a=(struct sockaddr_in){.sin_family=AF_INET};
#ifdef __APPLE__
    a->sin_len=sizeof *a;
#endif
    memcpy(&a->sin_port,g->mem+(p-g->base)+2,2);
    memcpy(&a->sin_addr,g->mem+(p-g->base)+4,4);
    return 1;
}
static int win_bind(Guest *g){
    struct sockaddr_in a;
    if(!g->net||net_fd(g)<0||g->r[8]<16||!ipv4(g,g->r[2],&a))return 0;
    return net_result(g,bind(net_fd(g),(struct sockaddr*)&a,sizeof a));
}
static int win_sendto(Guest *g){
    struct sockaddr_in a;
    U sp=g->r[4];
    if(!g->net||net_fd(g)<0||g->r[9]||!valid(g,sp,48)||read_le(g,sp+40,4)<16||
       !ipv4(g,read_le(g,sp+32,8),&a)||g->r[8]>65507||!valid(g,g->r[2],g->r[8]))return 0;
    return net_result(g,(int)sendto(net_fd(g),g->mem+(g->r[2]-g->base),g->r[8],0,(struct sockaddr*)&a,sizeof a));
}
static int win_recvfrom(Guest *g){
    U sp=g->r[4];
    if(!g->net||net_fd(g)<0||g->r[9]||!valid(g,sp,48)||g->r[8]>65535||!valid(g,g->r[2],g->r[8]))return 0;
    U addr=read_le(g,sp+32,8),len=read_le(g,sp+40,8);
    if(addr&&(!valid(g,addr,16)||!valid(g,len,4)||read_le(g,len,4)<16))return 0;
    struct sockaddr_in a;
    socklen_t size=sizeof a;
    int n=(int)recvfrom(net_fd(g),g->mem+(g->r[2]-g->base),g->r[8],MSG_DONTWAIT,(struct sockaddr*)&a,&size);
    if(n>=0&&addr){
        write_le(g,addr,2,2);write_le(g,len,16,4);
        memcpy(g->mem+(addr-g->base)+2,&a.sin_port,2);
        memcpy(g->mem+(addr-g->base)+4,&a.sin_addr,4);
        write_le(g,addr+8,0,8);
    }
    return net_result(g,n);
}
static int win_WSAGetLastError(Guest *g){if(!g->net)return 0;g->r[0]=g->net->error;return 1;}
