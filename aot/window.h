/* One borderless virtual display and one top-level window per guest UI thread.
   All input is serialized on the owning thread. Guest addresses are never
   cast to host pointers. The caller supplies a checked AOT callback resolver. */
typedef struct {U hwnd,wp,lp; W id,time,x,y;} WindowMessage;
typedef struct WindowState {
    U proc,instance,hwnd,focus,capture;
    W name[256],style,exstyle,x,y,width,height,screenWidth,screenHeight;
    W cursorX,cursorY,count,clock;
    B held[256],pressed[256];
    WindowMessage queue[64];
    int (*invoke)(Guest*,U,U,W,U,U);
} WindowState;
enum { WINDOW_ATOM=0xc001, WINDOW_DESKTOP=0x10010, WINDOW_HANDLE=0x10020 };

static U window_read(const B *p,W n){
    U a=0;
    for(W i=0;i<n;i++)a|=(U)p[i]<<(8*i);
    return a;
}
static int window_error(Guest *g,W code){
    g->error=code;g->r[0]=0;return 1;
}
static int window_valid(WindowState *s,U h){return h && h==s->hwnd;}
static W window_width(WindowState *s){return s->screenWidth?s->screenWidth:1280;}
static W window_height(WindowState *s){return s->screenHeight?s->screenHeight:720;}
static int window_name(Guest *g,U p,int save){
    WindowState *s=g->window;
    if(p<=65535)return !save && p==WINDOW_ATOM;
    for(W i=0;i<256;i++){
        if(p+2*i<p)return 0;
        const B *b=readable(g,p+2*i,2);
        if(!b)return 0;
        W ch=(W)window_read(b,2);
        if(ch>='A'&&ch<='Z')ch+=32;
        if(save)s->name[i]=ch;
        else if(s->name[i]!=ch)return 0;
        if(!ch)return i!=0;
    }
    return 0;
}
static int win_RegisterClassW(Guest *g){
    WindowState *s=g->window;
    const B *c=readable(g,g->r[1],72);
    if(!s||!c)return 0;
    if(s->proc)return window_error(g,1410);
    U proc=window_read(c+8,8);
    if(!proc||!window_name(g,window_read(c+64,8),1))return window_error(g,87);
    s->proc=proc;s->instance=window_read(c+24,8);
    g->r[0]=WINDOW_ATOM;return 1;
}
static int win_UnregisterClassW(Guest *g){
    WindowState *s=g->window;
    if(!s)return 0;
    if(!s->proc||s->instance!=g->r[2]||!window_name(g,g->r[1],0))return window_error(g,1411);
    if(s->hwnd)return window_error(g,1412);
    s->proc=0;g->r[0]=1;return 1;
}
static int win_CreateWindowExW(Guest *g){
    WindowState *s=g->window;
    if(!s||g->r[4]+96<g->r[4])return 0;
    const B *args=readable(g,g->r[4]+32,64);
    if(!args)return 0;
    if(!s->proc||!window_name(g,g->r[2],0))return window_error(g,1407);
    if(s->hwnd||window_read(args+32,8)||(g->r[9]&0x40000000))return 0;
    W x=window_read(args,4),y=window_read(args+8,4);
    W w=window_read(args+16,4),h=window_read(args+24,4);
    s->x=x==0x80000000?0:x;s->y=x==0x80000000?0:y;
    s->width=w==0x80000000?window_width(s):w;
    s->height=w==0x80000000?window_height(s):h;
    s->style=g->r[9];s->exstyle=g->r[1];
    g->r[0]=s->hwnd=WINDOW_HANDLE;
    if(s->style&0x10000000)s->focus=s->hwnd;
    return 1;
}
static int win_IsWindow(Guest *g){
    if(!g->window)return 0;
    g->r[0]=window_valid(g->window,g->r[1])||g->r[1]==WINDOW_DESKTOP;return 1;
}
static int win_DestroyWindow(Guest *g){
    WindowState *s=g->window;
    if(!s)return 0;
    if(!window_valid(s,g->r[1]))return window_error(g,1400);
    W keep=0;
    for(W i=0;i<s->count;i++)if(!s->queue[i].hwnd)s->queue[keep++]=s->queue[i];
    s->count=keep;s->hwnd=s->focus=s->capture=0;
    for(W i=0;i<256;i++)s->held[i]=s->pressed[i]=0;
    g->r[0]=1;return 1;
}
static int win_GetDesktopWindow(Guest *g){g->r[0]=WINDOW_DESKTOP;return 1;}
static int win_GetSystemMetrics(Guest *g){
    WindowState *s=g->window;
    if(!s)return 0;
    switch((W)g->r[1]){
    case 0:case 16:case 61:case 78:g->r[0]=window_width(s);break;
    case 1:case 17:case 62:case 79:g->r[0]=window_height(s);break;
    case 19:case 67:case 80:case 81:g->r[0]=1;break;
    case 43:g->r[0]=3;break;
    default:g->r[0]=0;
    }
    return 1;
}
static int window_rect(Guest *g,int client){
    WindowState *s=g->window;
    if(!s)return 0;
    int desk=g->r[1]==WINDOW_DESKTOP;
    if(!desk&&!window_valid(s,g->r[1]))return window_error(g,1400);
    U p=g->r[2];
    if(!writable(g,p,16))return 0;
    W x=client||desk?0:s->x,y=client||desk?0:s->y;
    store_guest(g,p,x,4);store_guest(g,p+4,y,4);
    store_guest(g,p+8,x+(desk?window_width(s):s->width),4);
    store_guest(g,p+12,y+(desk?window_height(s):s->height),4);
    g->r[0]=1;return 1;
}
static int win_GetClientRect(Guest *g){return window_rect(g,1);}
static int win_GetWindowRect(Guest *g){return window_rect(g,0);}
static int window_point(Guest *g,int client){
    WindowState *s=g->window;
    if(!s)return 0;
    if(!window_valid(s,g->r[1]))return window_error(g,1400);
    U p=g->r[2];B *b=writable(g,p,8);
    if(!b)return 0;
    store_guest(g,p,window_read(b,4)+(client?-s->x:s->x),4);
    store_guest(g,p+4,window_read(b+4,4)+(client?-s->y:s->y),4);
    g->r[0]=1;return 1;
}
static int win_ScreenToClient(Guest *g){return window_point(g,1);}
static int win_ClientToScreen(Guest *g){return window_point(g,0);}
static int win_ShowWindow(Guest *g){
    WindowState *s=g->window;
    if(!s)return 0;
    if(!window_valid(s,g->r[1]))return window_error(g,1400);
    g->r[0]=!!(s->style&0x10000000);
    if(g->r[2]){
        s->style|=0x10000000;
        if(g->r[2]!=4&&g->r[2]!=7&&g->r[2]!=8)s->focus=s->hwnd;
    }else{s->style&=~0x10000000u;s->focus=0;}
    return 1;
}
static int win_GetFocus(Guest *g){
    if(!g->window)return 0;
    g->r[0]=g->window->focus;return 1;
}
static int win_GetForegroundWindow(Guest *g){return win_GetFocus(g);}
static int win_GetActiveWindow(Guest *g){return win_GetFocus(g);}
static int win_SetFocus(Guest *g){
    WindowState *s=g->window;
    if(!s)return 0;
    if(g->r[1]&&g->r[1]!=s->hwnd)return window_error(g,1400);
    g->r[0]=s->focus;s->focus=g->r[1];return 1;
}
static int win_SetActiveWindow(Guest *g){return win_SetFocus(g);}
static int win_SetForegroundWindow(Guest *g){
    if(!g->window)return 0;
    if(!window_valid(g->window,g->r[1]))return window_error(g,1400);
    g->window->focus=g->r[1];g->r[0]=1;return 1;
}
static int window_post(WindowState *s,U h,W id,U wp,U lp){
    if(s->count>=64)return 0;
    s->queue[s->count++]=(WindowMessage){h,wp,lp,id,++s->clock,s->cursorX,s->cursorY};
    return 1;
}
static int win_PostMessageW(Guest *g){
    WindowState *s=g->window;
    if(!s)return 0;
    if(g->r[1]&&g->r[1]!=s->hwnd)return window_error(g,1400);
    if(!window_post(s,g->r[1],g->r[2],g->r[8],g->r[9]))return window_error(g,1816);
    g->r[0]=1;return 1;
}
static int win_PostQuitMessage(Guest *g){
    return g->window&&window_post(g->window,0,18,(W)g->r[1],0);
}
static int win_PeekMessageW(Guest *g){
    WindowState *s=g->window;
    U p=g->r[1],h=g->r[2],sp=g->r[4];
    if(!s||sp+36<sp)return 0;
    const B *flags=readable(g,sp+32,4);
    if(!flags||!writable(g,p,48))return 0;
    W remove=flags[0]&1,lo=g->r[8],hi=g->r[9];
    for(W i=0;i<s->count;i++){
        WindowMessage m=s->queue[i];
        if(m.id!=18){
            if(h && (h==~0ull?m.hwnd!=0:h!=m.hwnd))continue;
            if((lo||hi)&&(m.id<lo||m.id>hi))continue;
        }
        store_guest(g,p,m.hwnd,8);store_guest(g,p+8,m.id,8);
        store_guest(g,p+16,m.wp,8);store_guest(g,p+24,m.lp,8);
        store_guest(g,p+32,m.time,4);store_guest(g,p+36,m.x,4);
        store_guest(g,p+40,m.y,4);store_guest(g,p+44,0,4);
        if(remove){
            --s->count;
            for(;i<s->count;i++)s->queue[i]=s->queue[i+1];
        }
        g->r[0]=1;return 1;
    }
    g->r[0]=0;return 1;
}
/* Result 2 requests a checked WndProc transfer, 1 means immediate return. */
static int window_prepare(Guest *g,int queued){
    WindowState *s=g->window;
    if(!s)return 0;
    if(queued){
        const B *m=readable(g,g->r[1],48);
        if(!m)return 0;
        g->r[1]=window_read(m,8);g->r[2]=window_read(m+8,4);
        g->r[8]=window_read(m+16,8);g->r[9]=window_read(m+24,8);
    }
    if(!g->r[1]){g->r[0]=0;return 1;}
    if(g->r[1]!=s->hwnd)return window_error(g,1400);
    g->r[2]=(W)g->r[2];
    return s->proc?2:0;
}
static int window_dispatch(Guest *g,int queued){
    int result=window_prepare(g,queued);
    if(result!=2)return result;
    WindowState *s=g->window;
    return s->invoke&&s->invoke(g,s->proc,g->r[1],g->r[2],g->r[8],g->r[9]);
}
static int win_DispatchMessageW(Guest *g){return window_dispatch(g,1);}
static int win_SendMessageW(Guest *g){return window_dispatch(g,0);}
static int window_key(WindowState *s,W vk,int down){
    if(!s||vk>=256||!s->focus)return 0;
    W bits=1u|((W)s->held[vk]<<30)|(down?0:0x80000000u);
    if(!window_post(s,s->focus,down?256:257,vk,bits))return 0;
    if(down&&!s->held[vk])s->pressed[vk]=1;
    s->held[vk]=!!down;return 1;
}
static int win_GetAsyncKeyState(Guest *g){
    WindowState *s=g->window;
    W key=g->r[1];
    if(!s||key>=256)return 0;
    g->r[0]=(s->held[key]<<15)|s->pressed[key];s->pressed[key]=0;return 1;
}
