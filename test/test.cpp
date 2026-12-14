 
int Func1(int i){
    return i + 2;
}
void Func2(){
    int f2 = Func1(5);
    return;

}

int main() {
    Func2();
    return 0;
}