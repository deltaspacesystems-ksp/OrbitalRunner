int udp_test(void){
    Datagram net={0};B mem[512]={0};
    Guest g={.base=0x10000,.mem=mem,.size=512,.budget=500,.net=&net};
    U *r=g.r;
    int ok=0;
    r[1]=2;r[2]=2;r[8]=17;r[4]=g.base+256;
    if(!udp_socket(&g)||r[0]!=1||!udp_socket(&g)||r[0]!=2)goto done;
    write_le(&g,g.base,2,2);
    mem[4]=127;mem[7]=1;
    r[1]=1;r[2]=g.base;r[8]=16;
    if(!udp_bind(&g)||r[0])goto done;
    struct sockaddr_in addr;
    socklen_t size=sizeof addr;
    if(getsockname(net_fd(&g),(struct sockaddr*)&addr,&size))goto done;
    memcpy(mem+2,&addr.sin_port,2);
    memcpy(mem+32,"ORBIT",5);
    r[1]=2;r[2]=g.base+32;r[8]=5;
    write_le(&g,r[4]+32,g.base,8);write_le(&g,r[4]+40,16,8);
    if(!udp_sendto(&g)||r[0]!=5)goto done;
    r[1]=1;r[2]=g.base+64;r[8]=32;
    struct pollfd wait={.fd=net_fd(&g),.events=POLLIN};
    if(poll(&wait,1,1000)!=1)goto done;
    write_le(&g,r[4]+32,g.base+128,8);write_le(&g,r[4]+40,g.base+96,8);
    write_le(&g,g.base+96,16,4);
    if(!udp_recvfrom(&g)||r[0]!=5||memcmp(mem+64,"ORBIT",5)||mem[132]!=127)goto done;
    if(!udp_recvfrom(&g)||r[0]!=0xffffffffu||!udp_WSAGetLastError(&g)||r[0]!=10035)goto done;
    if(!udp_closesocket(&g)||r[0])goto done;
    r[1]=2;
    ok=udp_closesocket(&g)&&!r[0];
done:
    for(int i=0;i<8;i++)if(net.slots[i])close(net.slots[i]-1);
    return ok;
}
