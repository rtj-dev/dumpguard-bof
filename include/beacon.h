// beacon.h - Havoc C2 BOF SDK Header
//provides dynamic function resolution and output functions for Beacon Object Files
#ifndef BEACON_H
#define BEACON_H

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>
#include <midles.h>
#include <stdint.h>

//include security headers for SSPI types
#define SECURITY_WIN32
#include <security.h>
#include <ntsecapi.h>
#include <bcrypt.h>
#include <winldap.h>
#include <dsgetdc.h>

#ifdef BOF
//bOF-specific declarations

//define DECLSPEC_IMPORT first (needed for Beacon API declarations)
#ifndef DECLSPEC_IMPORT
#define DECLSPEC_IMPORT __declspec(dllimport)
#endif

// ============================================================
//beacon output callbacks
// ============================================================
#define CALLBACK_OUTPUT      0x0
#define CALLBACK_OUTPUT_OEM  0x1e
#define CALLBACK_ERROR       0x0d
#define CALLBACK_OUTPUT_UTF8 0x20

//data parsing API
typedef struct {
    char* original;
    char* buffer;
    int length;
    int size;
} datap;

//format API for building output
typedef struct {
    char* original;
    char* buffer;
    int length;
    int size;
} formatp;

//beacon API functions (provided by C2 loader - MUST have DECLSPEC_IMPORT)
DECLSPEC_IMPORT void    BeaconDataParse(datap* parser, char* buffer, int size);
DECLSPEC_IMPORT int     BeaconDataInt(datap* parser);
DECLSPEC_IMPORT short   BeaconDataShort(datap* parser);
DECLSPEC_IMPORT int     BeaconDataLength(datap* parser);
DECLSPEC_IMPORT char*   BeaconDataExtract(datap* parser, int* size);

DECLSPEC_IMPORT void    BeaconFormatAlloc(formatp* format, int maxsz);
DECLSPEC_IMPORT void    BeaconFormatReset(formatp* format);
DECLSPEC_IMPORT void    BeaconFormatFree(formatp* format);
DECLSPEC_IMPORT void    BeaconFormatAppend(formatp* format, char* text, int len);
DECLSPEC_IMPORT void    BeaconFormatPrintf(formatp* format, char* fmt, ...);
DECLSPEC_IMPORT char*   BeaconFormatToString(formatp* format, int* size);
DECLSPEC_IMPORT void    BeaconFormatInt(formatp* format, int value);

DECLSPEC_IMPORT void    BeaconPrintf(int type, char* fmt, ...);
DECLSPEC_IMPORT void    BeaconOutput(int type, char* data, int len);

DECLSPEC_IMPORT BOOL    BeaconUseToken(HANDLE token);
DECLSPEC_IMPORT void    BeaconRevertToken(void);
DECLSPEC_IMPORT BOOL    BeaconIsAdmin(void);

DECLSPEC_IMPORT void    BeaconGetSpawnTo(BOOL x86, char* buffer, int length);
DECLSPEC_IMPORT void    BeaconInjectProcess(HANDLE hProc, int pid, char* payload, int p_len, int p_offset, char* arg, int a_len);
DECLSPEC_IMPORT void    BeaconInjectTemporaryProcess(PROCESS_INFORMATION* pInfo, char* payload, int p_len, int p_offset, char* arg, int a_len);
DECLSPEC_IMPORT void    BeaconCleanupProcess(PROCESS_INFORMATION* pInfo);

DECLSPEC_IMPORT BOOL    toWideChar(char* src, wchar_t* dst, int max);

// ============================================================
//dynamic Function Resolution Macros (Havoc style)
// ============================================================

//macro to declare Win32 API imports
#define WINBASEAPI DECLSPEC_IMPORT
#define WINUSERAPI DECLSPEC_IMPORT
#define NTSYSAPI DECLSPEC_IMPORT

//function prototypes resolved via GetProcAddress
//these macros generate the dynamic resolution code

//dFR - Dynamic Function Resolution
//usage: DFR(MODULE, FUNCTION) expands to MODULE$FUNCTION
//bOF loader resolves this at load time

//mSVCRT function declarations (BOF loader resolves these)
DECLSPEC_IMPORT void* __cdecl MSVCRT$memcpy(void*, const void*, size_t);
DECLSPEC_IMPORT void* __cdecl MSVCRT$memset(void*, int, size_t);
DECLSPEC_IMPORT int   __cdecl MSVCRT$memcmp(const void*, const void*, size_t);
DECLSPEC_IMPORT void* __cdecl MSVCRT$memmove(void*, const void*, size_t);
DECLSPEC_IMPORT size_t __cdecl MSVCRT$strlen(const char*);
DECLSPEC_IMPORT size_t __cdecl MSVCRT$wcslen(const wchar_t*);
DECLSPEC_IMPORT wchar_t* __cdecl MSVCRT$wcscpy(wchar_t*, const wchar_t*);
DECLSPEC_IMPORT int   __cdecl MSVCRT$sprintf(char*, const char*, ...);
DECLSPEC_IMPORT int   __cdecl MSVCRT$_snprintf(char*, size_t, const char*, ...);
DECLSPEC_IMPORT int   __cdecl MSVCRT$_vsnprintf(char*, size_t, const char*, va_list);
DECLSPEC_IMPORT void* __cdecl MSVCRT$malloc(size_t);
DECLSPEC_IMPORT void  __cdecl MSVCRT$free(void*);
DECLSPEC_IMPORT void* __cdecl MSVCRT$calloc(size_t, size_t);
DECLSPEC_IMPORT void* __cdecl MSVCRT$realloc(void*, size_t);

//redirect bare function names to MSVCRT$ versions
#define memcpy   MSVCRT$memcpy
#define memset   MSVCRT$memset
#define memcmp   MSVCRT$memcmp
#define memmove  MSVCRT$memmove
#define strlen   MSVCRT$strlen
#define wcslen   MSVCRT$wcslen
#define wcscpy   MSVCRT$wcscpy
#define sprintf  MSVCRT$sprintf
#define _snprintf MSVCRT$_snprintf
#define _vsnprintf MSVCRT$_vsnprintf
#define malloc   MSVCRT$malloc
#define free     MSVCRT$free
#define calloc   MSVCRT$calloc
#define realloc  MSVCRT$realloc

//kernel32 imports
WINBASEAPI HMODULE WINAPI KERNEL32$GetModuleHandleW(LPCWSTR);
WINBASEAPI HMODULE WINAPI KERNEL32$GetModuleHandleA(LPCSTR);
WINBASEAPI HMODULE WINAPI KERNEL32$LoadLibraryA(LPCSTR);
WINBASEAPI HMODULE WINAPI KERNEL32$LoadLibraryW(LPCWSTR);
WINBASEAPI FARPROC WINAPI KERNEL32$GetProcAddress(HMODULE, LPCSTR);
WINBASEAPI BOOL WINAPI KERNEL32$FreeLibrary(HMODULE);
WINBASEAPI HLOCAL WINAPI KERNEL32$LocalAlloc(UINT, SIZE_T);
WINBASEAPI HLOCAL WINAPI KERNEL32$LocalFree(HLOCAL);
WINBASEAPI HLOCAL WINAPI KERNEL32$LocalReAlloc(HLOCAL, SIZE_T, UINT);
WINBASEAPI LPVOID WINAPI KERNEL32$HeapAlloc(HANDLE, DWORD, SIZE_T);
WINBASEAPI BOOL WINAPI KERNEL32$HeapFree(HANDLE, DWORD, LPVOID);
WINBASEAPI HANDLE WINAPI KERNEL32$GetProcessHeap(void);
WINBASEAPI void WINAPI KERNEL32$RtlMoveMemory(PVOID, const VOID*, SIZE_T);
WINBASEAPI void WINAPI KERNEL32$RtlZeroMemory(PVOID, SIZE_T);
WINBASEAPI DWORD WINAPI KERNEL32$GetLastError(void);
WINBASEAPI void WINAPI KERNEL32$SetLastError(DWORD);
WINBASEAPI int WINAPI KERNEL32$MultiByteToWideChar(UINT, DWORD, LPCCH, int, LPWSTR, int);
WINBASEAPI int WINAPI KERNEL32$WideCharToMultiByte(UINT, DWORD, LPCWCH, int, LPSTR, int, LPCCH, LPBOOL);
WINBASEAPI void WINAPI KERNEL32$Sleep(DWORD);
WINBASEAPI BOOL WINAPI KERNEL32$CloseHandle(HANDLE);
WINBASEAPI void WINAPI KERNEL32$GetSystemTime(LPSYSTEMTIME);
WINBASEAPI BOOL WINAPI KERNEL32$FileTimeToSystemTime(const FILETIME*, LPSYSTEMTIME);
WINBASEAPI void WINAPI KERNEL32$GetLocalTime(LPSYSTEMTIME);
WINBASEAPI BOOL WINAPI KERNEL32$GetComputerNameW(LPWSTR, LPDWORD);
WINBASEAPI HANDLE WINAPI KERNEL32$CreateToolhelp32Snapshot(DWORD, DWORD);
WINBASEAPI BOOL WINAPI KERNEL32$Process32FirstW(HANDLE, LPPROCESSENTRY32W);
WINBASEAPI BOOL WINAPI KERNEL32$Process32NextW(HANDLE, LPPROCESSENTRY32W);
WINBASEAPI HANDLE WINAPI KERNEL32$OpenProcess(DWORD, BOOL, DWORD);

//crypt32 for certificate parsing
DECLSPEC_IMPORT PCCERT_CONTEXT WINAPI CRYPT32$CertCreateCertificateContext(DWORD, const BYTE*, DWORD);
DECLSPEC_IMPORT BOOL WINAPI CRYPT32$CertFreeCertificateContext(PCCERT_CONTEXT);

//secur32 / SSPI
typedef SECURITY_STATUS (WINAPI* PFN_AcquireCredentialsHandleW)(
    LPWSTR, LPWSTR, ULONG, PLUID, PVOID, SEC_GET_KEY_FN, PVOID, PCredHandle, PTimeStamp);
typedef SECURITY_STATUS (WINAPI* PFN_InitializeSecurityContextW)(
    PCredHandle, PCtxtHandle, LPWSTR, ULONG, ULONG, ULONG, PSecBufferDesc, ULONG, PCtxtHandle, PSecBufferDesc, PULONG, PTimeStamp);
typedef SECURITY_STATUS (WINAPI* PFN_AcceptSecurityContext)(
    PCredHandle, PCtxtHandle, PSecBufferDesc, ULONG, ULONG, PCtxtHandle, PSecBufferDesc, PULONG, PTimeStamp);
typedef SECURITY_STATUS (WINAPI* PFN_FreeContextBuffer)(PVOID);
typedef SECURITY_STATUS (WINAPI* PFN_DeleteSecurityContext)(PCtxtHandle);
typedef SECURITY_STATUS (WINAPI* PFN_FreeCredentialsHandle)(PCredHandle);
typedef SECURITY_STATUS (WINAPI* PFN_QueryContextAttributesW)(PCtxtHandle, ULONG, PVOID);
typedef SECURITY_STATUS (WINAPI* PFN_CompleteAuthToken)(PCtxtHandle, PSecBufferDesc);

//nTDLL
NTSYSAPI NTSTATUS NTAPI NTDLL$NtQuerySystemTime(PLARGE_INTEGER);
NTSYSAPI NTSTATUS NTAPI NTDLL$RtlRandomEx(PULONG);

//advapi32 - registry functions removed (not used)

//wS2_32 for KDC communication
typedef int (WINAPI* PFN_WSAStartup)(WORD, LPWSADATA);
typedef int (WINAPI* PFN_WSACleanup)(void);
typedef SOCKET (WINAPI* PFN_socket)(int, int, int);
typedef int (WINAPI* PFN_connect)(SOCKET, const struct sockaddr*, int);
typedef int (WINAPI* PFN_send)(SOCKET, const char*, int, int);
typedef int (WINAPI* PFN_recv)(SOCKET, char*, int, int);
typedef int (WINAPI* PFN_closesocket)(SOCKET);
typedef struct hostent* (WINAPI* PFN_gethostbyname)(const char*);
typedef u_short (WINAPI* PFN_htons)(u_short);
typedef u_long (WINAPI* PFN_htonl)(u_long);
typedef u_short (WINAPI* PFN_ntohs)(u_short);
typedef u_long (WINAPI* PFN_ntohl)(u_long);
typedef int (WINAPI* PFN_select)(int, fd_set*, fd_set*, fd_set*, const struct timeval*);
typedef int (WINAPI* PFN_ioctlsocket)(SOCKET, long, u_long*);
typedef int (WINAPI* PFN_setsockopt)(SOCKET, int, int, const char*, int);

//bCrypt
typedef NTSTATUS (WINAPI* PFN_BCryptOpenAlgorithmProvider)(BCRYPT_ALG_HANDLE*, LPCWSTR, LPCWSTR, ULONG);
typedef NTSTATUS (WINAPI* PFN_BCryptCloseAlgorithmProvider)(BCRYPT_ALG_HANDLE, ULONG);
typedef NTSTATUS (WINAPI* PFN_BCryptGetProperty)(BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG*, ULONG);
typedef NTSTATUS (WINAPI* PFN_BCryptCreateHash)(BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE*, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI* PFN_BCryptHashData)(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI* PFN_BCryptFinishHash)(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI* PFN_BCryptDestroyHash)(BCRYPT_HASH_HANDLE);
typedef NTSTATUS (WINAPI* PFN_BCryptGenerateSymmetricKey)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE*, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI* PFN_BCryptEncrypt)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, VOID*, PUCHAR, ULONG, PUCHAR, ULONG, ULONG*, ULONG);
typedef NTSTATUS (WINAPI* PFN_BCryptDecrypt)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, VOID*, PUCHAR, ULONG, PUCHAR, ULONG, ULONG*, ULONG);
typedef NTSTATUS (WINAPI* PFN_BCryptDestroyKey)(BCRYPT_KEY_HANDLE);
typedef NTSTATUS (WINAPI* PFN_BCryptSetProperty)(BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG);
typedef NTSTATUS (WINAPI* PFN_BCryptGenRandom)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, ULONG);

//secur32 identity
typedef BOOLEAN (WINAPI* PFN_GetUserNameExW)(EXTENDED_NAME_FORMAT, LPWSTR, PULONG);

//advapi32 identity
typedef BOOL (WINAPI* PFN_GetUserNameW)(LPWSTR, LPDWORD);

//wldap32 (addcomputer mode)
typedef LDAP* (LDAPAPI* PFN_ldap_sslinitW)(PWCHAR, ULONG, int);
typedef LDAP* (LDAPAPI* PFN_ldap_initW)(const PWCHAR, ULONG);
typedef ULONG (LDAPAPI* PFN_ldap_set_optionW)(LDAP*, int, const void*);
typedef INT (LDAPAPI* PFN_ldap_sasl_bind_sW)(LDAP*, const PWCHAR, const PWCHAR, const BERVAL*, PLDAPControlW*, PLDAPControlW*, PBERVAL*);
typedef ULONG (LDAPAPI* PFN_ldap_bind_sW)(LDAP*, const PWCHAR, const PWCHAR, ULONG);
typedef ULONG (LDAPAPI* PFN_ldap_add_sW)(LDAP*, PWCHAR, LDAPModW*[]);
typedef ULONG (LDAPAPI* PFN_ldap_modify_sW)(LDAP*, PWCHAR, LDAPModW*[]);
typedef ULONG (LDAPAPI* PFN_ldap_delete_sW)(LDAP*, const PWCHAR);
typedef ULONG (LDAPAPI* PFN_ldap_unbind)(LDAP*);
typedef ULONG (LDAPAPI* PFN_ldap_get_optionW)(LDAP*, int, void*);
typedef VOID (LDAPAPI* PFN_ldap_memfreeW)(PWCHAR);
typedef ULONG (LDAPAPI* PFN_LdapGetLastError)(VOID);
typedef ULONG (LDAPAPI* PFN_ldap_search_sW)(LDAP*, const PWCHAR, ULONG, const PWCHAR, PWCHAR[], ULONG, LDAPMessage**);
typedef LDAPMessage* (LDAPAPI* PFN_ldap_first_entry)(LDAP*, LDAPMessage*);
typedef LDAPMessage* (LDAPAPI* PFN_ldap_next_entry)(LDAP*, LDAPMessage*);
typedef ULONG (LDAPAPI* PFN_ldap_count_entries)(LDAP*, LDAPMessage*);
typedef PWCHAR (LDAPAPI* PFN_ldap_get_dnW)(LDAP*, LDAPMessage*);
typedef PWCHAR* (LDAPAPI* PFN_ldap_get_valuesW)(LDAP*, LDAPMessage*, const PWCHAR);
typedef ULONG (LDAPAPI* PFN_ldap_value_freeW)(PWCHAR*);
typedef ULONG (LDAPAPI* PFN_ldap_msgfree)(LDAPMessage*);

//netapi32 (DC locator for addcomputer mode)
typedef DWORD (WINAPI* PFN_DsGetDcNameW)(LPCWSTR, LPCWSTR, GUID*, LPCWSTR, ULONG, PDOMAIN_CONTROLLER_INFOW*);
typedef DWORD (WINAPI* PFN_NetApiBufferFree)(LPVOID);

//crypt32 (runtime self-signed cert for credssp binding hash)
typedef PCCERT_CONTEXT (WINAPI* PFN_CertCreateSelfSignCertificate)(HCRYPTPROV_OR_NCRYPT_KEY_HANDLE, PCERT_NAME_BLOB, DWORD, PCRYPT_KEY_PROV_INFO, PCRYPT_ALGORITHM_IDENTIFIER, PSYSTEMTIME, PSYSTEMTIME, PCERT_EXTENSIONS);
typedef BOOL (WINAPI* PFN_CertStrToNameW)(DWORD, LPCWSTR, DWORD, void*, BYTE*, DWORD*, LPCWSTR*);

//rpcrt4 message pickling (ntlmv2 CredIso NDR via the MIDL engine)
typedef RPC_STATUS (RPC_ENTRY* PFN_MesEncodeDynBufferHandleCreate)(char**, unsigned __LONG32*, handle_t*);
typedef RPC_STATUS (RPC_ENTRY* PFN_MesBufferHandleReset)(handle_t, unsigned __LONG32, MIDL_ES_CODE, char**, unsigned __LONG32, unsigned __LONG32*);
typedef RPC_STATUS (RPC_ENTRY* PFN_MesHandleFree)(handle_t);
typedef size_t (RPC_ENTRY* PFN_NdrMesTypeAlignSize3)(handle_t, const MIDL_TYPE_PICKLING_INFO*, const MIDL_STUBLESS_PROXY_INFO*, const unsigned __LONG32**, unsigned __LONG32, const void*);
typedef void (RPC_ENTRY* PFN_NdrMesTypeEncode3)(handle_t, const MIDL_TYPE_PICKLING_INFO*, const MIDL_STUBLESS_PROXY_INFO*, const unsigned __LONG32**, unsigned __LONG32, const void*);
typedef void (RPC_ENTRY* PFN_NdrMesTypeDecode3)(handle_t, const MIDL_TYPE_PICKLING_INFO*, const MIDL_STUBLESS_PROXY_INFO*, const unsigned __LONG32**, unsigned __LONG32, void*);


//macros for BOF
//undef conflicting macros from Windows headers
#ifdef RtlMoveMemory
#undef RtlMoveMemory
#endif
#ifdef RtlZeroMemory
#undef RtlZeroMemory
#endif

#define DGB_GetModuleHandleW    KERNEL32$GetModuleHandleW
#define DGB_GetModuleHandleA    KERNEL32$GetModuleHandleA
#define DGB_LoadLibraryA        KERNEL32$LoadLibraryA
#define DGB_LoadLibraryW        KERNEL32$LoadLibraryW
#define DGB_GetProcAddress      KERNEL32$GetProcAddress
#define DGB_FreeLibrary         KERNEL32$FreeLibrary
#define DGB_LocalAlloc          KERNEL32$LocalAlloc
#define DGB_LocalFree           KERNEL32$LocalFree
#define DGB_LocalReAlloc        KERNEL32$LocalReAlloc
#define DGB_HeapAlloc           KERNEL32$HeapAlloc
#define DGB_HeapFree            KERNEL32$HeapFree
#define DGB_GetProcessHeap      KERNEL32$GetProcessHeap
#define DGB_RtlMoveMemory       KERNEL32$RtlMoveMemory
#define DGB_RtlZeroMemory       KERNEL32$RtlZeroMemory
#define DGB_GetLastError        KERNEL32$GetLastError
#define DGB_SetLastError        KERNEL32$SetLastError
#define DGB_MultiByteToWideChar KERNEL32$MultiByteToWideChar
#define DGB_WideCharToMultiByte KERNEL32$WideCharToMultiByte
#define DGB_Sleep               KERNEL32$Sleep
#define DGB_CloseHandle         KERNEL32$CloseHandle
#define DGB_GetSystemTime       KERNEL32$GetSystemTime
#define DGB_GetLocalTime        KERNEL32$GetLocalTime

#define DGB_NtQuerySystemTime   NTDLL$NtQuerySystemTime
#define DGB_RtlRandomEx         NTDLL$RtlRandomEx


//non-prefixed aliases for compatibility (BOF mode)
#define GetModuleHandleW    DGB_GetModuleHandleW
#define GetModuleHandleA    DGB_GetModuleHandleA
#define LoadLibraryA        DGB_LoadLibraryA
#define LoadLibraryW        DGB_LoadLibraryW
#define GetProcAddress      DGB_GetProcAddress
#define FreeLibrary         DGB_FreeLibrary
#define LocalAlloc          DGB_LocalAlloc
#define LocalFree           DGB_LocalFree
#define LocalReAlloc        DGB_LocalReAlloc
#define RtlMoveMemory       DGB_RtlMoveMemory
#define RtlZeroMemory       DGB_RtlZeroMemory

#else
//non-BOF compilation (regular Windows build)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

//stub BeaconPrintf for non-BOF builds
#define BeaconPrintf(type, fmt, ...) printf(fmt, ##__VA_ARGS__)
#define BeaconOutput(type, data, len) fwrite(data, 1, len, stdout)

#endif //bOF

#ifndef LMEM_FIXED
#define LMEM_FIXED 0x0000
#endif

#ifndef LMEM_ZEROINIT
#define LMEM_ZEROINIT 0x0040
#endif

#ifndef LPTR
#define LPTR (LMEM_FIXED | LMEM_ZEROINIT)
#endif

#endif //bEACON_H
