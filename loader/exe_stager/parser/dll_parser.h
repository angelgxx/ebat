#include <windows.h>
#include <stdint.h>
#include "crt/vector.h"
#include "crt/Mystring.h"






DWORD FindExportRVA_ByHash(const Vector<BYTE>& dllBuf, DWORD funcHash);