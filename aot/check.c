int main(void){
    if (!orbital_test()) return 1;
    if (!flow_test()) return 2;
    if (!vector_test()) return 3;
    if (!memory_test()) return 4;
    return 0;
}
