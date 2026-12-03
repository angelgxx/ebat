#include <stdio.h>
#include <windows.h>
#include "crt/Mystring.h"
#include "crt/vector.h"


typedef BOOL (WINAPI *pCryptBinaryToStringA)(
    const BYTE*, DWORD, DWORD, LPSTR, LPDWORD);

typedef BOOL (WINAPI *pCryptStringToBinaryA)(
    LPCSTR, DWORD, DWORD, BYTE*, LPDWORD, LPDWORD, LPDWORD);


 typedef NTSTATUS (WINAPI *pBCryptOpenAlgorithmProvider)(
    BCRYPT_ALG_HANDLE*, LPCWSTR, LPCWSTR, ULONG);

typedef NTSTATUS (WINAPI *pBCryptCloseAlgorithmProvider)(
    BCRYPT_ALG_HANDLE, ULONG);

typedef NTSTATUS (WINAPI *pBCryptSetProperty)(
    BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG);

typedef NTSTATUS (WINAPI *pBCryptGenerateSymmetricKey)(
    BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE*, PUCHAR, ULONG,
    PUCHAR, ULONG, ULONG);

typedef NTSTATUS (WINAPI *pBCryptDestroyKey)(
    BCRYPT_KEY_HANDLE);

typedef NTSTATUS (WINAPI *pBCryptDecrypt)(
    BCRYPT_KEY_HANDLE, PUCHAR, ULONG, VOID*,
    PUCHAR, ULONG, PUCHAR, ULONG, ULONG*, ULONG);


static MyString base64_encode(const Vector<BYTE>& data);

    
Vector<BYTE> base64_decode(const MyString& b64);

MyString EncryptBody(const MyString& plaintext);
MyString DecryptBody(const MyString& b64);

// MyString encode_payload(const MyString& plaintext);
// MyString decode_payload(const MyString& base64_cipher);

Vector<BYTE> aesCbcDecrypt(
    const Vector<BYTE>& key,
    const Vector<BYTE>& iv,
    const Vector<BYTE>& ciphertext);

Vector<BYTE> decryptShellCode(
    const MyString& key,
    const MyString& iv,
    const MyString& blob);

