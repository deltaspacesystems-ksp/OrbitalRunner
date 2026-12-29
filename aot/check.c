int main(void){
    if (!orbital_test()) return 1;
    if (!flow_test()) return 2;
    if (!vector_test()) return 3;
    if (!memory_test()) return 4;
    if (!dispatch_test()) return 5;
    if (!heap_test()) return 6;
    for(int i=0;i<32;i++) if (!thread_test()) return 7;
    if (!graphics_test()) return 8;
    if (!udp_test()) return 9;
    if (!register_test()) return 10;
    if (!graph_test()) return 11;
    if (!loader_test()) return 12;
    if (!window_test() || !window_input_test(0x57)) return 13;
    return 0;
}


