static int window_check_proc(Guest *g,U proc,U h,W id,U wp,U lp){
    if(proc!=0x8888||h!=WINDOW_HANDLE||id!=0x400||wp!=0x100000001ull||lp!=99)return 0;
    g->r[0]=42;return 1;
}
int window_test(void){
    Guest g={0};
    WindowState s={0};
    B mem[512]={0};
    U base=0x20000,cls=base+128,msg=base+256;
    g.mem=mem;g.base=g.r[4]=base;g.size=sizeof mem;g.window=&s;
    write_le(&g,cls+8,0x8888,8);write_le(&g,cls+64,cls+80,8);
    write_le(&g,cls+80,'X',2);
    g.r[1]=cls;
    if(!win_RegisterClassW(&g)||g.r[0]!=WINDOW_ATOM)return 0;
    g.r[1]=0;g.r[2]=WINDOW_ATOM;
    write_le(&g,base+32,-5,4);write_le(&g,base+40,7,4);
    write_le(&g,base+48,640,4);write_le(&g,base+56,480,4);
    if(!win_CreateWindowExW(&g)||g.r[0]!=WINDOW_HANDLE)return 0;
    g.r[1]=s.hwnd;g.r[2]=msg;
    if(!win_GetWindowRect(&g)||read_le(&g,msg+8,4)!=635)return 0;
    if(!win_GetClientRect(&g)||read_le(&g,msg+12,4)!=480)return 0;
    if(!win_ClientToScreen(&g)||read_le(&g,msg,4)!=0xfffffffbu)return 0;
    if(!win_ScreenToClient(&g)||read_le(&g,msg,8))return 0;
    g.r[2]=1;
    if(!win_ShowWindow(&g)||g.r[0]||!window_key(&s,65,1))return 0;
    g.r[1]=65;
    if(!win_GetAsyncKeyState(&g)||g.r[0]!=32769||!win_GetAsyncKeyState(&g)||g.r[0]!=32768)return 0;
    g.r[1]=s.hwnd;g.r[2]=0x400;g.r[8]=0x100000001ull;g.r[9]=99;
    if(!win_PostMessageW(&g)||!g.r[0])return 0;
    g.r[1]=msg;g.r[2]=0;g.r[8]=g.r[9]=0x400;
    write_le(&g,base+32,0,4);
    if(!win_PeekMessageW(&g)||!g.r[0]||s.count!=2||win_DispatchMessageW(&g))return 0;
    s.invoke=window_check_proc;
    g.r[1]=msg;g.r[2]=0;g.r[8]=g.r[9]=0x400;
    write_le(&g,base+32,1,4);
    if(!win_PeekMessageW(&g)||s.count!=1||!win_DispatchMessageW(&g)||g.r[0]!=42)return 0;
    g.r[1]=7;
    if(!win_PostQuitMessage(&g))return 0;
    g.r[1]=base+480;g.r[2]=0;g.r[8]=g.r[9]=0x400;
    if(win_PeekMessageW(&g)||s.count!=2)return 0;
    g.r[1]=msg;
    if(!win_PeekMessageW(&g)||read_le(&g,msg+8,4)!=18||read_le(&g,msg+16,8)!=7)return 0;
    for(W i=1;i<64;i++)if(!window_key(&s,65,1))return 0;
    if(window_key(&s,65,0)||!s.held[65])return 0;
    g.r[1]=s.hwnd;
    if(!win_DestroyWindow(&g)||s.count||s.focus||s.held[65])return 0;
    g.r[1]=WINDOW_ATOM;
    return win_UnregisterClassW(&g)&&g.r[0]==1;
}
int window_input_test(W vk){
    if(!vk||vk>255)return 0;
    WindowState s={0};
    Guest g={0};
    B mem[128]={0};
    g.mem=mem;g.base=g.r[4]=0x10000;g.size=sizeof mem;g.window=&s;
    s.focus=s.hwnd=WINDOW_HANDLE;
    U msg=g.base+64;
    write_le(&g,g.base+32,1,4);
    for(W i=0;i<2;i++){
        if(!window_key(&s,vk,!i))return 0;
        g.r[1]=vk;
        if(!win_GetAsyncKeyState(&g)||g.r[0]!=(i?0:0x8001))return 0;
        g.r[1]=msg;g.r[2]=s.hwnd;
        if(!win_PeekMessageW(&g)||!g.r[0]||read_le(&g,msg,8)!=s.hwnd||
           read_le(&g,msg+8,4)!=256+i||read_le(&g,msg+16,8)!=vk||
           read_le(&g,msg+24,4)!=(i?0xc0000001u:1))return 0;
    }
    return win_PeekMessageW(&g)&&!g.r[0];
}
