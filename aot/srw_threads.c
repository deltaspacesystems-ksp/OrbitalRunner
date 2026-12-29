/* Linux host stress test of guest_srw: cat aot/guest.h aot/guest_services.h > hdr.h
   gcc -O1 -w -fsanitize=thread -pthread -include hdr.h aot/srw_threads.c -lm -o srw && ./srw */
#include <pthread.h>
static U cell[2];
static unsigned long shared_count,seen;
static void *work(void *arg){
    Guest g={.base=0x10000,.size=8,.mem=(B*)cell,.tid=(W)(U)arg};
    g.r[1]=0x10000;
    for(int k=0;k<20000;k++){
        int write=k%4==0;
        g.budget=~0ULL;
        if(!guest_srw(&g,write?2:1))return (void*)1;
        if(write)shared_count++;else __atomic_fetch_add(&seen,shared_count&1,__ATOMIC_RELAXED);
        if(!guest_srw(&g,write?6:5))return (void*)1;
    }
    return 0;
}
int main(void){
    pthread_t t[4];void *bad=0,*r;
    for(U i=0;i<4;i++)pthread_create(&t[i],0,work,(void*)(i+1));
    for(int i=0;i<4;i++){pthread_join(t[i],&r);if(r)bad=r;}
    return bad||shared_count!=20000||cell[0];
}
