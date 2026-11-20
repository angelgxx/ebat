#include "antisandbox.h"





bool SleepDetection(){
    ULONGLONG t1 = GetTickCount64();
    Sleep(3000);
    ULONGLONG t2 = GetTickCount64();

    if((t2 - t1) < 2500){
        return true;
    }
    return false;
    
}


bool MouseDetection(){
    POINT p1;
    GetCursorPos(&p1);
    Sleep(2000);
    POINT p2;
    GetCursorPos(&p2);
    if(p1.x == p2.x && p1.y == p2.y){
        return true;
    }
    return false;
}